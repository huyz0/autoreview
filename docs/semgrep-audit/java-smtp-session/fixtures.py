"""Source-only SMTP provider controls. No fixture sends a message during replay."""

from textwrap import dedent, indent


def block(source):
    return dedent(source).strip() + "\n"


MESSAGE = block('''
    email.setFrom("alerts@example.invalid");
    email.addTo("operations@example.invalid");
    email.setSubject("Daily report");
    email.setMsg("The daily report is ready.");
''')

FRESH = block('''
    Email email = new SimpleEmail();
    email.setHostName("relay.example.invalid");
''')

TLS = 'email.setSSLOnConnect(true);\n'
CHECK = 'email.setSSLCheckServerIdentity(true);\n'
STARTTLS = 'email.setStartTLSEnabled(true);\n'
REQUIRED = 'email.setStartTLSRequired(true);\n'

SESSION = block('''
    Properties properties = new Properties();
    properties.setProperty("mail.smtp.host", "relay.example.invalid");
    properties.setProperty("mail.transport.protocol.rfc822", "smtp");
    properties.setProperty("mail.smtp.ssl.enable", "true");
    properties.setProperty("mail.smtp.ssl.checkserveridentity", "true");
    email.setMailSession(Session.getInstance(properties));
''')


def method(name, setup, label, *, before=None, terminal="email.send();"):
    body = (FRESH if before is None else before) + setup + MESSAGE
    return (f"    void {name}() throws EmailException {{\n" + indent(body, "        ")
            + f"        {terminal} // control: {label}\n    }}\n")


LEGACY = '''package audit.delivery;

import javax.mail.Session;
import java.util.Properties;
import org.apache.commons.mail.Email;
import org.apache.commons.mail.EmailException;
import org.apache.commons.mail.SimpleEmail;

final class Delivery {
''' + "\n".join((
    method("implicitTlsDefault", TLS, "implicit-tls-builder-host-check-unset"),
    method("implicitTlsProtected", TLS + CHECK, "implicit-tls-explicit-host-check"),
    method("downgradedIdentity", TLS + CHECK + "email.setSSLCheckServerIdentity(false);\n",
           "same-object-later-false"),
    method("restoredIdentity", TLS + "email.setSSLCheckServerIdentity(false);\n" + CHECK,
           "same-object-later-true"),
    method("differentReceiver", TLS + "Email draft = new SimpleEmail();\n"
           "draft.setSSLCheckServerIdentity(true);\n", "host-check-on-different-object"),
    method("sameReceiverAlias", TLS + "Email alias = email;\n"
           "alias.setSSLCheckServerIdentity(true);\n", "host-check-through-stable-alias"),
    method("reallocated", TLS + CHECK + "email = new SimpleEmail();\n"
           'email.setHostName("relay.example.invalid");\n' + TLS, "replacement-discards-host-check"),
    method("requiredStartTlsDefault", STARTTLS + REQUIRED, "required-starttls-host-check-unset"),
    method("requiredStartTlsProtected", STARTTLS + REQUIRED + CHECK, "required-starttls-host-check-enabled"),
    method("explicitRequiredOnly", REQUIRED + CHECK, "required-only-omits-host-check-property-commons-email-1-6"),
    method("opportunisticStartTls", STARTTLS, "opportunistic-upgrade-outside-required-transport"),
    method("plainPortNumber", "email.setSmtpPort(465);\n", "port-alone-does-not-enable-tls"),
    method("discardedDraft", TLS, "constructed-without-smtp-send", terminal="email.buildMimeMessage();"),
    method("preparedThenSent", TLS + CHECK, "prepared-message-reuses-secure-session",
           terminal="email.buildMimeMessage();\n        email.sendMimeMessage();"),
    method("frozenThenChecked", TLS, "late-setter-prevents-send",
           terminal="email.getMailSession();\n        email.setSSLCheckServerIdentity(true);\n        email.send();"),
    method("resentThroughWrongApi", TLS, "send-after-build-rejects-before-smtp",
           terminal="email.buildMimeMessage();\n        email.send();"),
    method("explicitSessionClean", SESSION, "fresh-explicit-session-enforces-host-verification",
           before="Email email = new SimpleEmail();\n"),
    method("explicitSessionDisabled",
           SESSION.replace('ssl.checkserveridentity", "true"', 'ssl.checkserveridentity", "false"'),
           "fresh-explicit-session-disables-host-verification",
           before="Email email = new SimpleEmail();\n"),
)) + '''
    void injectedSession(Session session) throws EmailException {
        Email email = new SimpleEmail();
        email.setMailSession(session);
''' + indent(MESSAGE, "        ") + '''
        email.send(); // control: container-or-caller-session-unknown
    }

    void tunneledLocalRelay() throws EmailException {
        Email email = new SimpleEmail();
        email.setHostName("localhost");
''' + indent(MESSAGE, "        ") + '''
        email.send(); // control: local-relay-outside-bound-tls-scope
    }
}
'''

MODERN = '''package audit.modern;

import org.apache.commons.mail2.jakarta.Email;
import org.apache.commons.mail2.jakarta.EmailException;
import org.apache.commons.mail2.jakarta.SimpleEmail;

final class ModernDelivery {
''' + "\n".join((
    method("implicitTlsDefault", TLS, "jakarta-implicit-tls-builder-host-check-unset"),
    method("implicitTlsProtected", TLS + CHECK, "jakarta-implicit-tls-explicit-host-check"),
)) + "}\n"

HOMONYM = block('''
    package audit.preview;

    final class Preview {
        static final class SimpleEmail {
            void setSSLOnConnect(boolean previewMode) {}
            void send() {}
        }

        void render() {
            var email = new SimpleEmail();
            email.setSSLOnConnect(true);
            email.send(); // control: local-homonym-has-no-smtp-operation
        }
    }
''')

FILES = {
    "legacy/src/main/java/audit/delivery/Delivery.java": LEGACY,
    "modern/src/main/java/audit/modern/ModernDelivery.java": MODERN,
    "preview/src/main/java/audit/preview/Preview.java": HOMONYM,
}


def pom(name, artifact, version):
    return f"""\
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>audit.fixtures</groupId>
  <artifactId>{name}</artifactId>
  <version>1</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>{artifact}</artifactId>
      <version>{version}</version>
    </dependency>
  </dependencies>
</project>
"""


PROJECTS = {
    "legacy/pom.xml": pom("smtp-legacy", "commons-email", "1.6.0"),
    "modern/pom.xml": pom("smtp-modern", "commons-email2-jakarta", "2.0.0-M1"),
}
