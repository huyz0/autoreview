resource "google_sql_database_instance" "diagnostic_policy" {
  name             = "fixture-diagnostic-policy"
  database_version = "POSTGRES_16"
  region           = "us-central1"

  settings {
    tier = "db-custom-2-7680"

    database_flags {
      name  = "log_min_duration_statement"
      value = "250"
    }

    database_flags {
      name  = "log_temp_files"
      value = "64"
    }
  }
}

resource "google_sql_database_instance" "wrong_for_diagnostic_scope" {
  name             = "fixture-wrong-for-diagnostic"
  database_version = "POSTGRES_16"
  region           = "us-central1"

  settings {
    tier = "db-custom-2-7680"

    database_flags {
      name  = "log_min_duration_statement"
      value = "-1" # audit: log_min_duration_statement
    }

    database_flags {
      name  = "log_temp_files"
      value = "0" # audit: log_temp_files
    }
  }
}
