import os
import subprocess
import tempfile
import shutil
import resource
import signal
import sys
from typing import Optional, Tuple, Dict, Any
from dataclasses import dataclass
import time

@dataclass
class SandboxResult:
    success: bool
    stdout: str
    stderr: str
    exit_code: int
    execution_time: float
    error_message: Optional[str] = None

class LinuxSandbox:
    def __init__(self, 
                 timeout: int = 5, 
                 memory_limit_mb: int = 256, 
                 cpu_limit: float = 1.0,
                 use_bubblewrap: bool = True):
        """
        初始化 Linux 沙箱
        
        :param timeout: 执行超时时间 (秒)
        :param memory_limit_mb: 内存限制 (MB)
        :param cpu_limit: CPU 时间限制 (秒)
        :param use_bubblewrap: 是否使用 bubblewrap 进行文件系统隔离
        """
        self.timeout = timeout
        self.memory_limit_mb = memory_limit_mb
        self.cpu_limit = cpu_limit
        self.use_bubblewrap = use_bubblewrap
        
        # 检查 bubblewrap 是否可用
        if self.use_bubblewrap:
            try:
                subprocess.run(["bwrap", "--version"], capture_output=True, check=True)
            except (subprocess.CalledProcessError, FileNotFoundError):
                print("警告: bubblewrap 未找到或不可用，将回退到基础进程隔离模式")
                self.use_bubblewrap = False

    def _setup_resource_limits(self):
        """设置当前进程的资源限制 (必须在子进程中调用)"""
        # 内存限制
        mem_bytes = self.memory_limit_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        
        # CPU 时间限制
        resource.setrlimit(resource.RLIMIT_CPU, (int(self.cpu_limit), int(self.cpu_limit)))
        
        # 禁止创建子进程 (可选，防止 fork bomb)
        resource.setrlimit(resource.RLIMIT_NPROC, (50, 50))
        
        # 限制打开文件数
        resource.setrlimit(resource.RLIMIT_NOFILE, (100, 100))

    def _build_bwrap_command(self, work_dir: str, cmd: list) -> list:
        """构建 bubblewrap 命令以实现文件系统隔离"""
        # bubblewrap 基本参数
        bwrap_cmd = ["bwrap"]
        
        # 1. 绑定挂载工作目录为根目录
        # --dev /dev : 挂载必要的设备节点
        # --proc /proc : 挂载 proc 文件系统
        # --bind <src> <dest> : 绑定挂载
        # --ro-bind <src> <dest> : 只读绑定挂载
        
        bwrap_cmd.extend([
            "--dev", "/dev",
            "--proc", "/proc",
            "--bind", work_dir, "/",  # 将工作目录映射为容器的根目录
            "--chdir", "/",           # 进入容器后的工作目录
            "--unshare-all",          # 隔离所有命名空间
            "--share-net",            # 如果需要网络可去掉此行，默认隔离网络
            "--die-with-parent"       # 父进程退出时子进程也退出
        ])
        
        # 如果需要访问某些系统二进制文件 (如 python3, gcc)，需要显式绑定
        # 这里我们假设命令是解释器的绝对路径，并尝试绑定它及其依赖
        # 简化处理：如果命令是绝对路径，绑定该文件
        if os.path.isabs(cmd[0]):
            # 绑定解释器本身
            bwrap_cmd.extend(["--ro-bind", cmd[0], cmd[0]])
            
            # 注意：生产环境需要递归绑定动态库依赖 (ldd)，这里做简化处理
            # 对于自动编程场景，通常只需要绑定解释器和标准库
            # 更严谨的做法是使用 --bind /usr/lib /usr/lib 等，但这会泄露宿主机信息
            # 这里的策略是：只允许访问工作目录，解释器通过 --ro-bind 显式注入
            
            # 为了简单演示，我们放宽一点，绑定 /usr/bin 和 /usr/lib 为只读
            # 在实际高安全场景下，应该构建最小根文件系统
            if os.path.exists("/usr/bin"):
                bwrap_cmd.extend(["--ro-bind", "/usr/bin", "/usr/bin"])
            if os.path.exists("/usr/lib"):
                bwrap_cmd.extend(["--ro-bind", "/usr/lib", "/usr/lib"])
            if os.path.exists("/lib64"):
                bwrap_cmd.extend(["--ro-bind", "/lib64", "/lib64"])
                
        return bwrap_cmd + cmd

    def run(self, code: str, language: str, extra_files: Optional[Dict[str, str]] = None) -> SandboxResult:
        """
        在沙箱中执行代码
        
        :param code: 源代码字符串
        :param language: 语言标识 ('python', 'cpp', 'java' 等)
        :param extra_files: 额外文件字典 {文件名: 内容}
        :return: SandboxResult
        """
        start_time = time.time()
        work_dir = None
        
        try:
            # 1. 创建临时工作目录
            work_dir = tempfile.mkdtemp(prefix="sandbox_")
            
            # 2. 写入主代码文件
            file_map = {
                "python": "main.py",
                "cpp": "main.cpp",
                "java": "Main.java",
                "javascript": "main.js",
                "go": "main.go"
            }
            
            if language not in file_map:
                return SandboxResult(
                    success=False, stdout="", stderr="", exit_code=-1,
                    execution_time=0, error_message=f"不支持的语言: {language}"
                )
            
            main_filename = file_map[language]
            main_path = os.path.join(work_dir, main_filename)
            
            with open(main_path, "w") as f:
                f.write(code)
            
            # 3. 写入额外文件
            if extra_files:
                for fname, content in extra_files.items():
                    # 防止路径遍历攻击
                    safe_fname = os.path.basename(fname)
                    fpath = os.path.join(work_dir, safe_fname)
                    with open(fpath, "w") as f:
                        f.write(content)
            
            # 4. 构建执行命令
            interpreter_map = {
                "python": ["python3", "-u", main_filename], # -u 强制不缓冲输出
                "javascript": ["node", main_filename],
                # C++/Go/Java 需要先编译，这里简化处理，实际需增加编译步骤
            }
            
            if language == "cpp":
                # 简单演示：先编译再运行 (实际应分离编译和运行步骤)
                compile_cmd = ["g++", "-O2", "-o", "main", main_filename]
                # 在沙箱外编译 (因为编译可能需要更多资源或时间，且编译产物是二进制的)
                # 安全起见，编译也可以在沙箱内，但为了演示清晰，这里直接在 work_dir 操作
                try:
                    subprocess.run(compile_cmd, cwd=work_dir, check=True, timeout=self.timeout)
                    cmd = ["./main"]
                except subprocess.CalledProcessError as e:
                    return SandboxResult(
                        success=False, stdout="", stderr=e.stderr.decode(), 
                        exit_code=e.returncode, execution_time=time.time()-start_time,
                        error_message="编译失败"
                    )
            elif language == "java":
                compile_cmd = ["javac", main_filename]
                try:
                    subprocess.run(compile_cmd, cwd=work_dir, check=True, timeout=self.timeout)
                    cmd = ["java", "-cp", work_dir, "Main"]
                except subprocess.CalledProcessError as e:
                    return SandboxResult(
                        success=False, stdout="", stderr=e.stderr.decode(), 
                        exit_code=e.returncode, execution_time=time.time()-start_time,
                        error_message="编译失败"
                    )
            else:
                cmd = interpreter_map.get(language)
                if not cmd:
                    return SandboxResult(
                        success=False, stdout="", stderr="", exit_code=-1,
                        execution_time=0, error_message=f"未配置语言 {language} 的执行命令"
                    )

            # 5. 准备最终执行命令 (是否包裹 bubblewrap)
            if self.use_bubblewrap:
                final_cmd = self._build_bwrap_command(work_dir, cmd)
            else:
                final_cmd = cmd
            
            # 6. 执行进程
            # 使用 preexec_fn 设置资源限制 (仅在非 bubblewrap 模式下有效，因为 bubblewrap 已经创建了子进程)
            preexec_fn = self._setup_resource_limits if not self.use_bubblewrap else None
            
            process = subprocess.Popen(
                final_cmd,
                cwd=work_dir if not self.use_bubblewrap else None, # bubblewrap 内部处理了 chdir
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=preexec_fn,
                # 如果是 bubblewrap，不需要设置 cwd，因为它在命令参数里了
                # 但 Popen 的 cwd 会影响寻找解释器的路径，所以如果不用 bwrap 必须设 cwd
            )
            
            try:
                stdout_bytes, stderr_bytes = process.communicate(timeout=self.timeout + 2) # 给一点缓冲时间
                exit_code = process.returncode
                success = (exit_code == 0)
                error_msg = None
                
            except subprocess.TimeoutExpired:
                process.kill()
                stdout_bytes, stderr_bytes = process.communicate()
                exit_code = -9 # SIGKILL
                success = False
                error_msg = f"执行超时 (>{self.timeout}秒)"
            
            execution_time = time.time() - start_time
            
            return SandboxResult(
                success=success,
                stdout=stdout_bytes.decode('utf-8', errors='replace') if stdout_bytes else "",
                stderr=stderr_bytes.decode('utf-8', errors='replace') if stderr_bytes else "",
                exit_code=exit_code,
                execution_time=execution_time,
                error_message=error_msg
            )
            
        except Exception as e:
            return SandboxResult(
                success=False,
                stdout="",
                stderr="",
                exit_code=-1,
                execution_time=time.time() - start_time,
                error_message=f"沙箱内部错误: {str(e)}"
            )
        finally:
            # 7. 清理临时目录
            if work_dir and os.path.exists(work_dir):
                try:
                    shutil.rmtree(work_dir)
                except Exception:
                    pass

if __name__ == "__main__":
    # 测试用例
    sandbox = LinuxSandbox(timeout=2, memory_limit_mb=64)
    
    # 测试 1: 正常 Python 代码
    print("--- 测试 1: 正常执行 ---")
    result = sandbox.run("print('Hello from Sandbox!')", "python")
    print(f"输出: {result.stdout}")
    print(f"状态: {'成功' if result.success else '失败'}")
    
    # 测试 2: 无限循环 (测试超时)
    print("\n--- 测试 2: 超时测试 ---")
    result = sandbox.run("while True: pass", "python")
    print(f"错误: {result.error_message}")
    print(f"耗时: {result.execution_time:.2f}s")
    
    # 测试 3: 内存限制 (尝试分配大内存)
    print("\n--- 测试 3: 内存限制测试 ---")
    # 尝试分配 100MB，但我们限制是 64MB
    code = "x = [1] * (100 * 1024 * 1024); print(len(x))"
    result = sandbox.run(code, "python")
    print(f"错误: {result.error_message or result.stderr[:100]}")
    
    # 测试 4: 文件系统隔离 (尝试读取 /etc/passwd)
    print("\n--- 测试 4: 文件系统隔离测试 ---")
    code = """
try:
    with open('/etc/passwd', 'r') as f:
        print(f.read()[:50])
except FileNotFoundError:
    print("文件不存在 (隔离成功)")
except PermissionError:
    print("无权限 (隔离成功)")
"""
    result = sandbox.run(code, "python")
    print(f"输出: {result.stdout}")
