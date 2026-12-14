package io.github.hyperos.privacywizard.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit

data class ShellResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
    val timedOut: Boolean = false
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

    suspend fun runRoot(command: String, timeoutSec: Long = 15): ShellResult =
        withContext(Dispatchers.IO) {
            runProcess(listOf("su", "-c", command), timeoutSec)
        }

    suspend fun runNormal(command: String, timeoutSec: Long = 10): ShellResult =
        withContext(Dispatchers.IO) {
            runProcess(listOf("sh", "-c", command), timeoutSec)
        }

    private fun runProcess(cmd: List<String>, timeoutSec: Long): ShellResult {
        return try {
            val process = ProcessBuilder(cmd).start()
            val outBuf = StringBuilder()
            val errBuf = StringBuilder()

            val outThread = Thread {
                BufferedReader(InputStreamReader(process.inputStream, Charsets.UTF_8)).use { reader ->
                    var line: String?
                    while (reader.readLine().also { line = it } != null) {
                        outBuf.append(line).append('\n')
                    }
                }
            }
            val errThread = Thread {
                BufferedReader(InputStreamReader(process.errorStream, Charsets.UTF_8)).use { reader ->
                    var line: String?
                    while (reader.readLine().also { line = it } != null) {
                        errBuf.append(line).append('\n')
                    }
                }
            }
            outThread.start()
            errThread.start()

            val finished = process.waitFor(timeoutSec, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                outThread.join(500)
                errThread.join(500)
                return ShellResult(
                    exitCode = -1,
                    stdout = outBuf.toString().trim(),
                    stderr = "命令执行超时 (${timeoutSec}s)",
                    timedOut = true
                )
            }

            outThread.join(1000)
            errThread.join(1000)
            ShellResult(
                exitCode = process.exitValue(),
                stdout = outBuf.toString().trim(),
                stderr = errBuf.toString().trim()
            )
        } catch (e: Exception) {
            ShellResult(
                exitCode = -1,
                stdout = "",
                stderr = e.message ?: e.javaClass.simpleName
            )
        }
    }
}
