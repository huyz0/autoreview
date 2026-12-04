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
    public void testGood() {
        assertEquals(5, doSomething());
    }
}
