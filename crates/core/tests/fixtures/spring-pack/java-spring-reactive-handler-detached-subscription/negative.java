import org.springframework.web.bind.annotation.PostMapping;
import reactor.core.publisher.Mono;
class Handler {
    @PostMapping("/jobs")
    Mono<String> start() { return job.start().thenReturn("accepted"); }
    void ownLifecycle() { job.start().subscribe(); }
}
