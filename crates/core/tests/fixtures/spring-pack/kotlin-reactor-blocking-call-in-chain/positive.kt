class Sample {
    fun fetch(): Flux<Widget> =
        repo.findById().flatMapMany { widget -> Flux.just(client.fetch(widget).block()) }
}
