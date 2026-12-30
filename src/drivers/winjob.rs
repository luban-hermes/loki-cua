//! Windows：用 Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）包住子进程。
//! `Child::kill` 只结束子进程本身；uv 拉起的 Python（编译字节码等）是孙进程，要靠 Job 一起结束。
//! 结束 Job 或关掉它的句柄（插件退出、崩溃时系统也会关）时，Job 里的进程全部结束。

use std::os::windows::io::AsRawHandle;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

pub struct KillJob(HANDLE);

impl KillJob {
    pub fn new() -> std::io::Result<Self> {
        // SAFETY：参数都是合法指针或空指针；句柄由 KillJob 持有，Drop 时关闭。
        unsafe {
            let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if h.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            let job = KillJob(h);
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(job)
        }
    }

    /// 把子进程放进 Job；之后它拉起的进程默认都在 Job 里。
    pub fn assign(&self, child: &std::process::Child) -> std::io::Result<()> {
        // SAFETY：child 的句柄在 child 存活期间有效。
        let ok = unsafe { AssignProcessToJobObject(self.0, child.as_raw_handle() as HANDLE) };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// 结束 Job 里的所有进程（子进程和孙进程）。
    pub fn terminate(&self) {
        // SAFETY：句柄有效。
        unsafe {
            TerminateJobObject(self.0, 1);
        }
    }
}

impl Drop for KillJob {
    fn drop(&mut self) {
        // SAFETY：句柄有效且只关一次；KILL_ON_JOB_CLOSE 让还在的进程随之结束。
        unsafe {
            CloseHandle(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };

    /// 孙进程是否已经结束（打不开说明已经没了）。
    fn exited_within(pid: u32, ms: u32) -> bool {
        unsafe {
            let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if h.is_null() {
                return true;
            }
            let r = WaitForSingleObject(h, ms);
            CloseHandle(h);
            r == WAIT_OBJECT_0
        }
    }

    /// 子进程（PowerShell）拉起一个孙进程（ping，60 秒）后，结束 Job：两个都结束。
    fn spawn_with_grandchild(dir: &std::path::Path) -> (std::process::Child, KillJob, u32) {
        let pid_file = dir.join("gc.pid");
        let script = format!(
            "$p = Start-Process -FilePath ping.exe -ArgumentList '-n','60','127.0.0.1' -WindowStyle Hidden -PassThru; \
             Set-Content -Path '{}' -Value $p.Id; Start-Sleep -Seconds 60",
            pid_file.display()
        );
        let child = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let job = KillJob::new().unwrap();
        job.assign(&child).unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let pid = loop {
            if let Ok(s) = std::fs::read_to_string(&pid_file) {
                if let Ok(p) = s.trim().parse::<u32>() {
                    break p;
                }
            }
            assert!(Instant::now() < deadline, "孙进程没起来");
            std::thread::sleep(Duration::from_millis(200));
        };
        assert!(!exited_within(pid, 0), "孙进程应该还在运行");
        (child, job, pid)
    }

    #[test]
    fn terminate_kills_grandchildren() {
        let dir = tempfile::tempdir().unwrap();
        let (mut child, job, pid) = spawn_with_grandchild(dir.path());
        job.terminate();
        child.wait().unwrap();
        assert!(exited_within(pid, 5000), "孙进程 {pid} 应随 Job 结束");
    }

    #[test]
    fn closing_job_kills_grandchildren() {
        let dir = tempfile::tempdir().unwrap();
        let (mut child, job, pid) = spawn_with_grandchild(dir.path());
        drop(job);
        child.wait().unwrap();
        assert!(
            exited_within(pid, 5000),
            "孙进程 {pid} 应随 Job 句柄关闭结束"
        );
    }
}
