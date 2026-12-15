package app.aethernext

import android.content.SharedPreferences
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

enum class ProcessExitBehavior {
    GRACEFUL,
    FORCED_ON_DESTROY,
    FORCED_ON_DESTROY_FORCIBLY,
    UNKILLABLE
}

/**
 * A live process does not hand its readers EOF: an empty stream let the engine
 * io thread finish the instant it started, so `start()` raced the very next
 * assertion and hid the "EOF is not death" bug. Bounded at ~200 ms so no test
 * leaks a parked thread.
 */
private class BlockingInputStream : InputStream() {
    @Volatile private var released = false

    override fun read(): Int {
        var waited = 0L
        while (!released && waited < 200) {
            Thread.sleep(10)
            waited += 10
        }
        return -1
    }

    fun release() {
        released = true
    }
}

class FakeProcess(
    private val behavior: ProcessExitBehavior = ProcessExitBehavior.GRACEFUL
) : Process() {
    private val stdout = BlockingInputStream()
    val destroyCalled = AtomicBoolean(false)
    val destroyForciblyCalled = AtomicBoolean(false)
    val waitCount = AtomicInteger(0)

    /** One sink per process, so a test can assert what was written to stdin. */
    val stdinSink = ByteArrayOutputStream()

    override fun getOutputStream(): OutputStream = stdinSink
    override fun getInputStream(): InputStream = stdout
    override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))

    val isTerminated: Boolean
        get() = when (behavior) {
            ProcessExitBehavior.GRACEFUL -> true
            ProcessExitBehavior.FORCED_ON_DESTROY -> destroyCalled.get()
            ProcessExitBehavior.FORCED_ON_DESTROY_FORCIBLY -> destroyForciblyCalled.get()
            ProcessExitBehavior.UNKILLABLE -> false
        }

    override fun isAlive(): Boolean {
        if (isTerminated) stdout.release()
        return !isTerminated
    }

    override fun exitValue(): Int = if (isTerminated) 0 else throw IllegalThreadStateException("Process still alive")

    override fun waitFor(): Int {
        if (!isTerminated && behavior == ProcessExitBehavior.UNKILLABLE) {
            throw InterruptedException("Unkillable")
        }
        return 0
    }

    override fun waitFor(timeout: Long, unit: TimeUnit): Boolean {
        waitCount.incrementAndGet()
        return isTerminated
    }

    override fun destroy() {
        destroyCalled.set(true)
        stdout.release()
    }

    override fun destroyForcibly(): Process {
        destroyForciblyCalled.set(true)
        stdout.release()
        return this
    }
}

class FakeProcessLauncher(
    var nextProcess: Process = FakeProcess(ProcessExitBehavior.GRACEFUL)
) : ProcessLauncher {
    var lastCommand: List<String>? = null
    var lastEnv: Map<String, String>? = null

    /** Counted atomically: the concurrency tests read it from other threads. */
    private val launches = AtomicInteger(0)
    val launchCount: Int get() = launches.get()

    override fun launch(command: List<String>, env: Map<String, String>): Process {
        launches.incrementAndGet()
        lastCommand = command
        lastEnv = env
        return nextProcess
    }
}

class FakeSharedPreferences(private val commitPredicate: () -> Boolean = { true }) : SharedPreferences {
    val map = mutableMapOf<String, Any?>()

    override fun getAll(): MutableMap<String, *> = map
    override fun getString(key: String?, defValue: String?): String? = map[key] as? String ?: defValue
    override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
    override fun getInt(key: String?, defValue: Int): Int = map[key] as? Int ?: defValue
    override fun getLong(key: String?, defValue: Long): Long = map[key] as? Long ?: defValue
    override fun getFloat(key: String?, defValue: Float): Float = map[key] as? Float ?: defValue
    override fun getBoolean(key: String?, defValue: Boolean): Boolean = map[key] as? Boolean ?: defValue
    override fun contains(key: String?): Boolean = map.containsKey(key)
    override fun edit(): SharedPreferences.Editor = FakeEditor(map, commitPredicate)
    override fun registerOnSharedPreferenceChangeListener(
        listener: SharedPreferences.OnSharedPreferenceChangeListener?,
    ) {}
    override fun unregisterOnSharedPreferenceChangeListener(
        listener: SharedPreferences.OnSharedPreferenceChangeListener?,
    ) {}

    class FakeEditor(
        private val map: MutableMap<String, Any?>,
        private val commitPredicate: () -> Boolean,
    ) : SharedPreferences.Editor {
        override fun putString(key: String?, value: String?): SharedPreferences.Editor {
            map[key ?: ""] = value
            return this
        }
        override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor = this
        override fun putInt(key: String?, value: Int): SharedPreferences.Editor {
            map[key ?: ""] = value
            return this
        }
        override fun putLong(key: String?, value: Long): SharedPreferences.Editor {
            map[key ?: ""] = value
            return this
        }
        override fun putFloat(key: String?, value: Float): SharedPreferences.Editor {
            map[key ?: ""] = value
            return this
        }
        override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor {
            map[key ?: ""] = value
            return this
        }
        override fun remove(key: String?): SharedPreferences.Editor {
            map.remove(key)
            return this
        }
        override fun clear(): SharedPreferences.Editor {
            map.clear()
            return this
        }
        override fun commit(): Boolean = commitPredicate()
        override fun apply() {}
    }
}
