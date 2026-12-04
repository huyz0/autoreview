class Sample {
    fun fetch(): Flux<Widget> =
        repo.findById().flatMapMany { widget -> client.fetch(widget).flux() }
}
