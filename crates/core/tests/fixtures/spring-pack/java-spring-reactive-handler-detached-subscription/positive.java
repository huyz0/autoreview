import org.springframework.web.bind.annotation.PostMapping;
import reactor.core.publisher.Mono;
class Handler {
    @PostMapping("/jobs")
    Mono<String> start() {
        job.start().subscribe();
        return Mono.just("accepted");
    }
}
