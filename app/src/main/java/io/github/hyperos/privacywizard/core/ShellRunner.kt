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
    val truncated: Boolean = false,
    val incompleteRead: Boolean = false
) {
    /**
     * 严格成功：退出码为 0、未超时、未被截断、流读取完整。
     * 防止任何调用方将截断或未读完的输出当作完整数据写回系统文件（修复 B01 / H09）。
     */
    val isSuccess: Boolean
        get() = exitCode == 0 && !timedOut && !truncated && !incompleteRead

    /** 仅用于纯诊断性大输出（明确允许日志截断但仍要求进程正常结束且无读取故障）。 */
    val exitZeroAllowTruncated: Boolean
        get() = exitCode == 0 && !timedOut && !incompleteRead

    val combined: String
        get() = buildString {
            if (stdout.isNotBlank()) append(stdout.trim())
            if (stderr.isNotBlank()) {
                if (isNotEmpty()) append('\n')
                append(stderr.trim())
            }
        }
}

internal data class DrainOutcome(
    val text: String,
    val truncated: Boolean,
    val error: Throwable?
)

object ShellRunner {
    const val MAX_RETAINED_CHARS = 256 * 1024

    suspend fun runRoot(command: String, timeoutSec: Long = 15): ShellResult =
        withContext(Dispatchers.IO) {
            runProcess(listOf("su", "-c", command), timeoutSec)
        }

    suspend fun runNormal(command: String, timeoutSec: Long = 10): ShellResult =
        withContext(Dispatchers.IO) {
            runProcess(listOf("sh", "-c", command), timeoutSec)
        }

    internal fun drainInputStream(
        stream: InputStream,
        maxRetainedChars: Int = MAX_RETAINED_CHARS
    ): DrainOutcome {
        val target = StringBuilder()
        var truncated = false
        return try {
            BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { reader ->
                val chunk = CharArray(4096)
                while (true) {
                    val n = reader.read(chunk)
                    if (n < 0) break
                    val remaining = maxRetainedChars - target.length
                    if (remaining > 0) {
                        val toCopy = minOf(n, remaining)
                        target.append(chunk, 0, toCopy)
                        if (n > remaining) {
                            truncated = true
                        }
                    } else if (n > 0) {
                        truncated = true
                    }
                }
            }
            DrainOutcome(target.toString(), truncated, null)
        } catch (t: Throwable) {
            DrainOutcome(target.toString(), truncated, t)
        }
    }

    private fun runProcess(cmd: List<String>, timeoutSec: Long): ShellResult {
        var process: Process? = null
        return try {
            process = ProcessBuilder(cmd).start()
            runCatching { process.outputStream.close() }

            val outResultRef = AtomicReference<DrainOutcome?>(null)
            val errResultRef = AtomicReference<DrainOutcome?>(null)

            val outThread = Thread {
                outResultRef.set(drainInputStream(process.inputStream))
            }.apply { isDaemon = true; start() }

            val errThread = Thread {
                errResultRef.set(drainInputStream(process.errorStream))
            }.apply { isDaemon = true; start() }

            val finished = process.waitFor(timeoutSec, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                runCatching { process.inputStream.close() }
                runCatching { process.errorStream.close() }
                val terminated = process.waitFor(2, TimeUnit.SECONDS)
                outThread.join(1000)
                errThread.join(1000)
                val outDone = !outThread.isAlive
                val errDone = !errThread.isAlive
                val outRes = if (outDone) outResultRef.get() else null
                val errRes = if (errDone) errResultRef.get() else null
                val termNote = if (terminated) "进程已终止" else "子进程可能仍在后台残留"
                return ShellResult(
                    exitCode = -1,
                    stdout = outRes?.text?.trim().orEmpty(),
                    stderr = "命令执行超时 (${timeoutSec}s，$termNote，执行状态未知)",
                    timedOut = true,
                    truncated = (outRes?.truncated == true) || (errRes?.truncated == true),
                    incompleteRead = !outDone || !errDone || !terminated
                )
            }

            outThread.join(3000)
            errThread.join(3000)
            if (outThread.isAlive || errThread.isAlive) {
                runCatching { process.inputStream.close() }
                runCatching { process.errorStream.close() }
                outThread.join(500)
                errThread.join(500)
                if (outThread.isAlive || errThread.isAlive) {
                    return ShellResult(
                        exitCode = -1,
                        stdout = "",
                        stderr = "命令已退出但输出流未在时限内结束，输出状态未知",
                        incompleteRead = true
                    )
                }
            }

            val outRes = outResultRef.get()
            val errRes = errResultRef.get()
            val ioFailure = outRes?.error ?: errRes?.error
            if (outRes == null || errRes == null || ioFailure != null) {
                return ShellResult(
                    exitCode = -1,
                    stdout = "",
                    stderr = "读取命令输出失败: ${ioFailure?.message ?: "流结果缺失"}",
                    truncated = (outRes?.truncated == true) || (errRes?.truncated == true),
                    incompleteRead = true
                )
            }

            ShellResult(
                exitCode = process.exitValue(),
                stdout = outRes.text.trim(),
                stderr = errRes.text.trim(),
                truncated = outRes.truncated || errRes.truncated,
                incompleteRead = false
            )
        } catch (e: Exception) {
            process?.let { p ->
                runCatching { p.destroyForcibly() }
                runCatching { p.inputStream.close() }
                runCatching { p.errorStream.close() }
            }
            ShellResult(
                exitCode = -1,
                stdout = "",
                stderr = e.message ?: e.javaClass.simpleName,
                incompleteRead = true
            )
        }
    }
}
