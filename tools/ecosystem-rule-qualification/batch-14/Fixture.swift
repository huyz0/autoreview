import ProbeRuntime

final class OwnedJob: @unchecked Sendable {
    let native = NativeJob()

    func waitForCancellation(linkNativeJob: Bool) async {
        await withTaskCancellationHandler {
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 10_000_000)
            }
        } onCancel: {
            if linkNativeJob {
                native.cancel()
            }
        }
    }
}

@main
struct CancellationFixture {
    static func main() async {
        for linked in [false, true] {
            let owner = OwnedJob()
            precondition(owner.native.running)
            let waiter = Task {
                await owner.waitForCancellation(linkNativeJob: linked)
            }
            waiter.cancel()
            await waiter.value
            let nativeIsRunning = owner.native.running
            precondition(nativeIsRunning == !linked)
            print("K20 swiftCancellationReachedNative=\(linked) nativeJobStillRunning=\(nativeIsRunning)")
            owner.native.cancel()
        }
    }
}
