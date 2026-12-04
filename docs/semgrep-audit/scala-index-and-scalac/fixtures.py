"""Scala membership and compiler-role controls, analyzed as source only."""

from textwrap import dedent


def source(text):
    return dedent(text).strip() + "\n"


INDEX = source('''
    package audit.orders

    import scala.collection.immutable.{AbstractSeq, List, Vector}

    object Lookup {
      def containsAny(codes: List[String], code: String): Boolean =
        codes.indexOf(code) >= 0 // control: whole-collection-membership-boundary

      def containsAnyEquivalent(codes: Vector[String], code: String): Boolean =
        codes.indexOf(code) > -1 // control: equivalent-membership-boundary

      def missingCode(codes: Vector[String], code: String): Boolean =
        codes.indexOf(code) == -1 // control: absent-sentinel

      def beginsAtFirst(codes: Vector[String], code: String): Boolean =
        codes.indexOf(code) == 0 // control: intentional-first-match-boundary

      def firstMatchFollowsHeader(codes: List[String], code: String): Boolean =
        codes.indexOf(code) > 0 // control: positional-intent-deliberately-excludes-zero

      def firstMatchFollowsTwoColumns(row: String, marker: String): Boolean =
        row.indexOf(marker) >= 2 // control: deliberate-string-column-threshold

      def afterLeadingSection(row: String, marker: String): Boolean =
        row.indexOf(marker, 1) > 0 // control: explicit-start-offset-excludes-zero-already

      def declaredMembershipOnly(codes: List[String], code: String): Boolean =
        codes.indexOf(code) > 0 // control: illustrative-membership-intent-needs-contract

      def stockStringImpossible: Boolean = {
        val label: String = "bob"
        label.indexOf("b") > 2 // control: impossible-bound-for-nonempty-stock-string-needle
      }

      def stringLastPosition: Boolean =
        "abc".indexOf("c") >= 2 // control: last-position-is-valid

      def emptyNeedleAtEnd: Boolean =
        "abc".indexOf("", 3) >= 3 // control: empty-needle-can-match-at-length

      def unicodeCodeUnitPosition: Boolean =
        "😀x".indexOf("x") >= 2 // control: java-string-index-counts-utf16-code-units

      def listImpossible: Boolean =
        List("blue", "green").indexOf("green") >= 2 // control: impossible-bound-for-stock-list

      def defaultMembership: Boolean =
        List("blue", "green").indexOf("blue") > 0 // control: constant-first-element-excluded-intent-unknown

      def defaultMembershipClean: Boolean =
        List("blue", "green").contains("blue") // control: stock-membership-method
    }

    final class Catalog(values: Vector[String]) extends AbstractSeq[String] {
      override def length: Int = values.length
      override def apply(index: Int): String = values(index)
      override def iterator: Iterator[String] = values.iterator

      override def contains[A1 >: String](code: A1): Boolean =
        values.indexOf(code) > 0 // control: stock-membership-override-excludes-first-element
    }

    final class GoodCatalog(values: Vector[String]) extends AbstractSeq[String] {
      override def length: Int = values.length
      override def apply(index: Int): String = values(index)
      override def iterator: Iterator[String] = values.iterator

      override def contains[A1 >: String](code: A1): Boolean =
        values.indexOf(code) >= 0 // control: stock-membership-override-includes-first-element
    }

    final class CustomIndex {
      def indexOf(label: String): Int = if (label == "blue") 1 else 0

      def has(label: String): Boolean =
        indexOf(label) > 0 // control: local-homonym-has-a-one-based-contract
    }
''')


def build(settings, *, scala="2.13.8"):
    return f'ThisBuild / scalaVersion := "{scala}"\n\n' + source(settings)


SBT = {
    "compile-alias": build('''
        Compile / scalacOptions += "-Ydebug" // control: scala-2-compile-diagnostic-alias
    '''),
    "compile-canonical": build('''
        Compile / scalacOptions ++= Seq("-deprecation", "-Vdebug") // control: scala-2-compile-diagnostics
    '''),
    "test-only": build('''
        Test / scalacOptions += "-Vdebug" // control: test-compiler-only
    '''),
    "later-remove": build('''
        Compile / scalacOptions += "-Vdebug" // control: option-later-removed
        Compile / scalacOptions -= "-Vdebug" // control: exact-removal
    '''),
    "alias-remains": build('''
        Compile / scalacOptions ++= Seq("-Vdebug", "-Ydebug")
        Compile / scalacOptions -= "-Vdebug" // control: equivalent-debug-alias-still-active
    '''),
    "later-replace": build('''
        Compile / scalacOptions += "-Ydebug" // control: option-later-replaced
        Compile / scalacOptions := Seq("-deprecation") // control: same-scope-replacement
    '''),
    "delegated-local": build('''
        scalacOptions += "-Vdebug" // control: unscoped-setting-retained-for-other-consumers
        Compile / scalacOptions := Seq("-deprecation") // control: compile-scope-local-value
    '''),
    "environment": build('''
        Compile / scalacOptions ++= {
          if (sys.env.get("SCALA_COMPILER_DIAGNOSTICS").contains("1")) Seq("-Vdebug") // control: environment-conditional-compilation
          else Seq.empty[String]
        }
    '''),
    "runtime-role": build('''
        Compile / run / fork := true
        Compile / run / javaOptions += "-Daudit.mode=normal" // control: application-jvm-options-separate
        Compile / scalacOptions ++= Seq("-deprecation", "-g:source") // control: debug-symbol-switch-is-separate
        val example = "-Vdebug" // control: unused-compiler-option-text
    '''),
    "scala3": build('''
        Compile / scalacOptions += "-Ydebug" // control: scala-3-option-model-not-established-by-scala-2
    ''', scala="3.3.1"),
    "project-role": build('''
        lazy val root = project.in(file(".")).aggregate(docExamples)
        lazy val docExamples = project.in(file("examples")).settings(
          Compile / scalacOptions += "-Vdebug" // control: compiler-options-target-aggregated-subproject
        )
    '''),
    "comment": build('''
        // Compile / scalacOptions += "-Vdebug" // control: commented-out-settings-are-inert
        Compile / scalacOptions += "-deprecation"
    '''),
}

INDEX_PATH = "typed/index/src/main/scala/audit/orders/Lookup.scala"
ADJACENT_PATH = "typed/play/conf/application.conf"
FILES = {
    INDEX_PATH: INDEX,
    **{f"typed/sbt/{name}/build.sbt": text for name, text in SBT.items()},
    ADJACENT_PATH: "play.http.session.secure = false\n",
}
