import org.springframework.scheduling.annotation.Async
 import java.util.concurrent.CompletableFuture
 class Jobs {
     @Async fun run(): Unit {}
     @Async fun result(): CompletableFuture<Int> = CompletableFuture.completedFuture(1)
     @example.Async fun local(): Int = 1
 }
