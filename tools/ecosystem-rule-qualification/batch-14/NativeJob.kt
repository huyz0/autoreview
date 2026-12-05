import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch

class NativeJob {
    private val work = CoroutineScope(Dispatchers.Default).launch(start = CoroutineStart.UNDISPATCHED) {
        awaitCancellation()
    }

    val running: Boolean
        get() = work.isActive

    fun cancel() {
        work.cancel()
    }
}
