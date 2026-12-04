import org.springframework.web.bind.annotation.PostMapping
import reactor.core.publisher.Mono
class Handler {
    @PostMapping("/jobs")
    fun start(): Mono<String> = job.start().thenReturn("accepted")
    fun ownLifecycle() { job.start().subscribe() }
}
