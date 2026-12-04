import org.springframework.data.jpa.repository.Query
 import org.springframework.data.jpa.repository.Modifying
 import org.springframework.data.jpa.repository.JpaRepository
 interface Jobs : JpaRepository<Job, Long> {
     @Query("select j from Job j") fun findOne(): Job
     @Modifying @Query("update Job set active = false") fun deactivate(): Int
     fun deleteByActive(active: Boolean): Int
 }
