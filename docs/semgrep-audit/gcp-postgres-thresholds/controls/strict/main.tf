locals {
  duration_milliseconds = "250"
  temp_kilobytes        = "64"
}

variable "duration_milliseconds" {
  type    = string
  default = "-1"
}

variable "temp_kilobytes" {
  type    = string
  default = "0"
}

variable "additional_flags" {
  type    = map(string)
  default = {}
}

resource "google_sql_database_instance" "explicit_policy_pair" {
  name             = "fixture-explicit-policy-pair"
  database_version = "POSTGRES_16"
  region           = "us-central1"

  settings {
    tier = "db-custom-2-7680"

    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }

    database_flags {
      name  = "log_temp_files"
      value = "0"
    }
  }
}

resource "google_sql_database_instance" "opposite_sentinels" {
  name             = "fixture-opposite-sentinels"
  database_version = "POSTGRES_16"
  region           = "us-central1"

  settings {
    tier = "db-custom-2-7680"

    database_flags {
      name  = "log_min_duration_statement"
      value = "0" # audit: log_min_duration_statement
    }

    database_flags {
      name  = "log_temp_files"
      value = "-1" # audit: log_temp_files
    }
  }
}

resource "google_sql_database_instance" "cloud_defaults" { # audit: log_min_duration_statement, log_temp_files
  name             = "fixture-cloud-defaults"
  database_version = "POSTGRES_16"
  region           = "us-central1"

  settings {
    tier = "db-custom-2-7680"
  }
}

resource "google_sql_database_instance" "local_constants" {
  name             = "fixture-local-constants"
  database_version = "POSTGRES_16"
  region           = "us-central1"

  settings {
    tier = "db-custom-2-7680"

    database_flags {
      name  = "log_min_duration_statement"
      value = local.duration_milliseconds
    }

    database_flags {
      name  = "log_temp_files"
      value = local.temp_kilobytes
    }
  }
}

resource "google_sql_database_instance" "numeric_literals" {
  name             = "fixture-numeric-literals"
  database_version = "POSTGRES_16"
  region           = "us-central1"

  settings {
    tier = "db-custom-2-7680"

    database_flags {
      name  = "log_min_duration_statement"
      value = 250 # numeric-required: log_min_duration_statement
    }

    database_flags {
      name  = "log_temp_files"
      value = -1 # numeric-required-and-forbidden: log_temp_files
    }
  }
}

resource "google_sql_database_instance" "overridable_values" {
  name             = "fixture-overridable-values"
  database_version = "POSTGRES_16"
  region           = "us-central1"

  settings {
    tier = "db-custom-2-7680"

    database_flags {
      name  = "log_min_duration_statement"
      value = var.duration_milliseconds
    }

    database_flags {
      name  = "log_temp_files"
      value = var.temp_kilobytes
    }
  }
}

resource "google_sql_database_instance" "ambiguous_duplicate_flag" {
  name             = "fixture-duplicate-flag"
  database_version = "POSTGRES_16"
  region           = "us-central1"

  settings {
    tier = "db-custom-2-7680"

    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }

    database_flags {
      name  = "log_min_duration_statement"
      value = "250"
    }

    database_flags {
      name  = "log_temp_files"
      value = "64" # audit: log_temp_files
    }
  }
}

resource "google_sql_database_instance" "unknown_inventory" {
  name             = "fixture-unknown-inventory"
  database_version = "POSTGRES_16"
  region           = "us-central1"

  settings {
    tier = "db-custom-2-7680"

    database_flags {
      name  = "log_temp_files"
      value = "64"
    }

    dynamic "database_flags" {
      for_each = var.additional_flags

      content {
        name  = database_flags.key
        value = database_flags.value
      }
    }
  }
}

resource "google_sql_database_instance" "other_engine" {
  name             = "fixture-other-engine"
  database_version = "MYSQL_8_0"
  region           = "us-central1"

  settings {
    tier = "db-custom-2-7680"
  }
}

resource "google_sql_database_instance" "numeric_opposite_duration" {
  name             = "fixture-numeric-opposite-duration"
  database_version = "POSTGRES_16"
  region           = "us-central1"

  settings {
    tier = "db-custom-2-7680"

    database_flags {
      name  = "log_min_duration_statement"
      value = 0 # numeric-required-and-forbidden: log_min_duration_statement
    }

    database_flags {
      name  = "log_temp_files"
      value = 0
    }
  }
}

resource "google_sql_database_instance" "numeric_matching_policy" {
  name             = "fixture-numeric-matching-policy"
  database_version = "POSTGRES_16"
  region           = "us-central1"

  settings {
    tier = "db-custom-2-7680"

    database_flags {
      name  = "log_min_duration_statement"
      value = -1
    }

    database_flags {
      name  = "log_temp_files"
      value = 0
    }
  }
}
