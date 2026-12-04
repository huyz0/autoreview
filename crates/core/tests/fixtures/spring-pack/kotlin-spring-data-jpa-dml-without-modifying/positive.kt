import org.springframework.data.jpa.repository.Query
 import org.springframework.data.jpa.repository.JpaRepository
 interface Jobs : JpaRepository<Job, Long> {
     @Query(value = "delete from Job")
     fun purge(): Int
 }
