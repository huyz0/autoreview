import org.junit.Test
import org.junit.Assert.assertEquals
import org.springframework.test.web.servlet.MockMvc

class FooTest {
    private lateinit var mvc: MockMvc

    @Test(expected = IllegalArgumentException::class)
    fun rejectsInvalidArgument() {
        parseInvalidArgument()
    }

    @Test
    fun checksResponse() {
        mvc.get("/visits").andExpect { status { isOk() } }
    }

    @Test
    fun testGood() {
        assertEquals(5, doSomething())
    }
}
