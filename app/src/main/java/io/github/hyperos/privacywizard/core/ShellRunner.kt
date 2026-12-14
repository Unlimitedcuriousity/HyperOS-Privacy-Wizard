package io.github.hyperos.privacywizard.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

data class ShellResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
    val timedOut: Boolean = false,
    val truncated: Boolean = false
) {
    val isSuccess: Boolean get() = exitCode == 0 && !timedOut
    val combined: String
        get() = buildString {
            if (stdout.isNotBlank()) append(stdout.trim())
            if (stderr.isNotBlank()) {
                if (isNotEmpty()) append('\n')
                append(stderr.trim())
            }
        }
}

object ShellRunner {
    private const val MAX_RETAINED_CHARS = 256 * 1024

    suspend fun runRoot(command: String, timeoutSec: Long = 15): ShellResult =
        withContext(Dispatchers.IO) {
            runProcess(listOf("su", "-c", command), timeoutSec)
        }

    suspend fun runNormal(command: String, timeoutSec: Long = 10): ShellResult =
        withContext(Dispatchers.IO) {
            runProcess(listOf("sh", "-c", command), timeoutSec)
        }

    private fun runProcess(cmd: List<String>, timeoutSec: Long): ShellResult {
        var process: Process? = null
        return try {
            process = ProcessBuilder(cmd).start()
            process.outputStream.close()

            val outBuf = StringBuilder()
            val errBuf = StringBuilder()
            val outTrunc = AtomicReference(false)
            val errTrunc = AtomicReference(false)
            val readErr = AtomicReference<Throwable?>(null)

            val outThread = Thread {
                drainStream(process.inputStream, outBuf, outTrunc, readErr)
            }.apply { isDaemon = true; start() }

            val errThread = Thread {
                drainStream(process.errorStream, errBuf, errTrunc, readErr)
            }.apply { isDaemon = true; start() }

            val finished = process.waitFor(timeoutSec, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                process.waitFor(2, TimeUnit.SECONDS)
                outThread.join(1000)
                errThread.join(1000)
                return ShellResult(
                    exitCode = -1,
                    stdout = outBuf.toString().trim(),
                    stderr = "命令执行超时 (${timeoutSec}s)，执行状态未知",
                    timedOut = true,
                    truncated = outTrunc.get() || errTrunc.get()
                )
            }

            outThread.join(3000)
            errThread.join(3000)
            val ioFailure = readErr.get()
            if (ioFailure != null) {
                return ShellResult(
                    exitCode = -1,
                    stdout = outBuf.toString().trim(),
                    stderr = "读取命令输出失败: ${ioFailure.message}",
                    truncated = outTrunc.get() || errTrunc.get()
                )
            }

            ShellResult(
                exitCode = process.exitValue(),
                stdout = outBuf.toString().trim(),
                stderr = errBuf.toString().trim(),
                truncated = outTrunc.get() || errTrunc.get()
            )
        } catch (e: Exception) {
            process?.destroyForcibly()
            ShellResult(
                exitCode = -1,
                stdout = "",
                stderr = e.message ?: e.javaClass.simpleName
            )
        }
    }

    private fun drainStream(
        stream: InputStream,
        target: StringBuilder,
        truncated: AtomicReference<Boolean>,
        errRef: AtomicReference<Throwable?>
    ) {
        try {
            BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { reader ->
                val chunk = CharArray(4096)
                while (true) {
                    val n = reader.read(chunk)
                    if (n < 0) break
                    val remaining = MAX_RETAINED_CHARS - target.length
                    if (remaining > 0) {
                        target.append(chunk, 0, minOf(n, remaining))
                    } else {
                        truncated.set(true)
                    }
                }
            }
        } catch (t: Throwable) {
            errRef.compareAndSet(null, t)
        }
    }
}
