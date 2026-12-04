import org.springframework.scheduling.annotation.Scheduled
 class Jobs {
     @Scheduled(fixedRate = 1000)
     suspend fun run() {}
     @example.Scheduled
     fun local(id: Int) { println(id) }
 }
