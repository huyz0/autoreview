import org.springframework.scheduling.annotation.Async;
 import java.util.concurrent.CompletableFuture;
 class Jobs {
     @Async void run() {}
     @Async CompletableFuture<Integer> result() { return CompletableFuture.completedFuture(1); }
     @example.Async int local() { return 1; }
 }
