class Sample {
    Flux<Widget> fetch() {
        return repo.findById().flatMapMany(widget -> client.fetch(widget).flux());
    }
}
