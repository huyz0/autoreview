import org.junit.Test;
import org.springframework.test.web.servlet.MockMvc;
import static org.junit.Assert.assertEquals;

public class FooTest {
    private MockMvc mvc;

    @Test(expected = IllegalArgumentException.class)
    public void rejectsInvalidArgument() {
        parseInvalidArgument();
    }

    @Test
    void checksResponse() throws Exception {
        mvc.perform(get("/visits")).andExpectAll(status().isOk(), header().exists("Content-Type"));
    }

    @Test
    public void upgradesThroughHelper() {
        executeAndCheckUpgrade("1.0", "2.0");
    }

    @Test
    public void verifiesThroughMockito() {
        service.run();
        verifyNoMoreInteractions(service);
    }

    @Test
    public void roundTripsThroughClassHelper() {
        roundTrip("value");
    }

    @Test
    @Disabled
    public void disabledUntilFixed() {
        doSomething();
    }

    @Test
    public void testGood() {
        assertEquals(5, doSomething());
    }

    private void roundTrip(String value) {
        assertEquals(value, decode(encode(value)));
    }
}
