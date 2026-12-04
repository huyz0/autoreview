import java.util.Hashtable;
import javax.naming.Context;
import javax.naming.directory.InitialDirContext;

class DirectoryConnection {
    void anonymousWithPrincipal() throws Exception {
        var env = new Hashtable<String, String>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        env.put(Context.PROVIDER_URL, "ldap://directory.example.invalid");
        env.put(Context.SECURITY_PRINCIPAL, "uid=reader");
        env.put(Context.SECURITY_AUTHENTICATION, "none"); // source: anonymous
        new InitialDirContext(env); // finding: anonymous
    }

    void emptySimplePassword() throws Exception {
        var env = new Hashtable<String, String>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        env.put(Context.PROVIDER_URL, "ldaps://directory.example.invalid");
        env.put(Context.SECURITY_PRINCIPAL, "uid=reader");
        env.put(Context.SECURITY_AUTHENTICATION, "simple");
        env.put(Context.SECURITY_CREDENTIALS, ""); // source: empty
        new InitialDirContext(env); // finding: empty
    }

    void replacedCredential(String password) throws Exception {
        var env = new Hashtable<String, String>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        env.put(Context.PROVIDER_URL, "ldaps://directory.example.invalid");
        env.put(Context.SECURITY_PRINCIPAL, "uid=reader");
        env.put(Context.SECURITY_AUTHENTICATION, "simple");
        env.put(Context.SECURITY_CREDENTIALS, "");
        env.put(Context.SECURITY_CREDENTIALS, password);
        new InitialDirContext(env);
    }
}
