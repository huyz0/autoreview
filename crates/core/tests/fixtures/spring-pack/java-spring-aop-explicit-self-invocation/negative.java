import org.springframework.transaction.annotation.Transactional;
class Service {
    Service peer;
    void submit() { peer.save(); this.validate(); }
    @Transactional void save() {}
    void validate() {}
}
