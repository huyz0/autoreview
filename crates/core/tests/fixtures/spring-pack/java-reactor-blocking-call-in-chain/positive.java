class Sample {
    Flux<Widget> fetch() {
        return repo.findById().flatMapMany(widget -> Flux.just(client.fetch(widget).block()));
    }
}
