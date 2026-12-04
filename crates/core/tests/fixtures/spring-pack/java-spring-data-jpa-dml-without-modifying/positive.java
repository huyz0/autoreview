import org.springframework.data.jpa.repository.Query;
 import org.springframework.data.jpa.repository.JpaRepository;
 interface Jobs extends JpaRepository<Job, Long> {
     @Query(value = "delete from Job")
     int purge();
 }
