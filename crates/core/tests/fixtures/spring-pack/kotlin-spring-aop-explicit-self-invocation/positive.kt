import org.springframework.transaction.annotation.Transactional
class Service {
    fun submit() { this.save() }
    @Transactional fun save() {}
}
