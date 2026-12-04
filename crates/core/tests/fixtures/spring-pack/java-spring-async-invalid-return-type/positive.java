import org.springframework.scheduling.annotation.Async;
 class Jobs {
     @Async
     int run() { return 1; }
 }
