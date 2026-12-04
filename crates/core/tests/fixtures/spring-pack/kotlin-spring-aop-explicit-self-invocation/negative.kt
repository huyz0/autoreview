import org.springframework.transaction.annotation.Transactional
class Service(private val peer: Service) {
    fun submit() { peer.save(); this.validate() }
    @Transactional fun save() {}
    fun validate() {}
}
