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
    fun upgradesThroughHelper() {
        executeAndCheckUpgrade("1.0", "2.0")
    }

    @Test
    fun verifiesWithMockk() {
        service.run()
        coVerify { service.load() }
    }

    @Test
    fun roundTripsThroughClassHelper() {
        roundTrip("value")
    }

    @Test
    fun failsWithType() {
        assertFailsWith<IllegalStateException> { doSomething() }
    }

    @Test
    fun chainedAssertion() {
        rule.onNodeWithTag("image").assertIsDisplayed()
    }

    @Test
    @Ignore
    fun disabledUntilFixed() {
        doSomething()
    }

    private fun roundTrip(value: String) {
        assertEquals(value, decode(encode(value)))
    }

    @Test
    fun testGood() {
        assertEquals(5, doSomething())
    }
}
