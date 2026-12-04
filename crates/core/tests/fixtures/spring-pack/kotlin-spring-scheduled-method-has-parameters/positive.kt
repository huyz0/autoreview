import org.springframework.scheduling.annotation.Scheduled
 class Jobs {
     @Scheduled(fixedRate = 1000)
     fun run(id: Int) { println(id) }
 }
