import org.springframework.data.jpa.repository.Query;
 import org.springframework.data.jpa.repository.Modifying;
 import org.springframework.data.jpa.repository.JpaRepository;
 interface Jobs extends JpaRepository<Job, Long> {
     @Query("select j from Job j") Job findOne();
     @Modifying @Query("update Job set active = false") int deactivate();
     int deleteByActive(boolean active);
 }
