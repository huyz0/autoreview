import java.util.Hashtable as Settings
import javax.naming.Context
import javax.naming.directory.InitialDirContext as Directory

fun anonymousWithPrincipal(): Directory {
    val env = Settings<String, String>()
    env[Context.INITIAL_CONTEXT_FACTORY] = "com.sun.jndi.ldap.LdapCtxFactory"
    env[Context.PROVIDER_URL] = "ldap://directory.example.invalid"
    env.put(Context.SECURITY_PRINCIPAL, "uid=reader")
    env.put(Context.SECURITY_AUTHENTICATION, "none") // source: anonymous
    return Directory(env) // finding: anonymous
}

fun emptySimplePassword(): Directory {
    val env = Settings<String, String>()
    env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory")
    env.put(Context.PROVIDER_URL, "ldaps://directory.example.invalid")
    env["java.naming.security.principal"] = "uid=reader"
    env.put(Context.SECURITY_AUTHENTICATION, "simple")
    env[Context.SECURITY_CREDENTIALS] = "" // source: empty
    return Directory(env) // finding: empty
}

fun deliberateAnonymous(): Directory {
    val env = Settings<String, String>()
    env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory")
    env.put(Context.PROVIDER_URL, "ldap://directory.example.invalid")
    env.put(Context.SECURITY_AUTHENTICATION, "none")
    return Directory(env)
}

fun simpleWithInheritedCredential(): Directory {
    val env = Settings<String, String>()
    env[Context.INITIAL_CONTEXT_FACTORY] = "com.sun.jndi.ldap.LdapCtxFactory"
    env[Context.PROVIDER_URL] = "ldaps://directory.example.invalid"
    env[Context.SECURITY_PRINCIPAL] = "uid=reader"
    env[Context.SECURITY_AUTHENTICATION] = "simple"
    return Directory(env)
}
