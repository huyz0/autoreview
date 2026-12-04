import org.springframework.scheduling.annotation.Scheduled;
 class Jobs {
     @Scheduled(fixedRate = 1000)
     void run(int id) {}
 }
