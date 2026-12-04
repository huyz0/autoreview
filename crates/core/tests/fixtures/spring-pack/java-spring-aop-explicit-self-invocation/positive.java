import org.springframework.transaction.annotation.Transactional;
class Service {
    void submit() { this.save(); }
    @Transactional void save() {}
}
