"""Ruby correctness fixtures for source-only baseline and future detector checks."""

RAW = (
    ("ruby/lang/security/divide-by-zero", "divide-by-zero", "lib/pinned_zero.rb",
     "ruby-integer-division-by-zero"),
    ("ruby/rails/correctness/rails-no-render-after-save", "rails-no-render-after-save",
     "app/controllers/articles_controller.rb", "rails-render-record-after-save"),
    ("ruby/rails/performance/ruby-rails-performance-indexes-are-really-beneficial",
     "ruby-rails-performance-indexes-are-beneficial", "db/migrate/20261110000000_create_products.rb",
     "rails-migration-unindexed-reference-column"),
    ("ruby/rails/security/brakeman/check-validation-regex", "check-validation-regex",
     "app/models/account.rb", "rails-format-validation-incomplete-anchors"),
    ("ruby/rails/security/brakeman/check-before-filter", "check-before-filter",
     "app/controllers/pinned_filters_controller.rb", "rails-scoped-callback-skipped-by-default"),
    ("ruby/rails/security/brakeman/check-http-verb-confusion", "check-http-verb-confusion",
     "app/controllers/accounts_controller.rb", "rails-get-branch-implicit-non-get-fallback"),
    ("ruby/rails/security/audit/detailed-exceptions", "detailed-exceptions",
     "config/environments/production.rb", "rails-detailed-exceptions-enabled"),
)

# Inline audit markers give anticipated exact native finding anchors. Rules that
# require application policy or substantive response/branch evidence can diverge
# from the lexical upstream marker set, as documented in the audit notes.
CONTROLS = {
    "lib/capacity.rb": '''def rows_per_partition(total)
  divisor = 0
  2 / divisor # hit ruby-integer-division-by-zero
end

def floats
  2.0 / 0
end

def unknown(divisor)
  10 / divisor
end

def proven_nonzero
  divisor = 0
  divisor = 2
  10 / divisor
end

def proven_integer
  total = 50
  total / 0 # hit ruby-integer-division-by-zero
end

def custom_division(units)
  units / 0
end
''',
    "app/models/article.rb": "class Article < ApplicationRecord\nend\n",
    "app/models/application_record.rb": '''class ApplicationRecord < ActiveRecord::Base
  primary_abstract_class
end
''',
    "app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\nend\n",
    "app/controllers/publishing_controller.rb": '''class PublishingController < ApplicationController
  def create
    article = Article.new(title: "Spring catalogue")
    article.save
    render article # hit rails-render-record-after-save
  end

  def create_with_redirect
    article = Article.new(title: "Summer catalogue")
    if article.save
      redirect_to article
    else
      render :new, status: :unprocessable_entity
    end
  end

  def preview
    article = Article.new(title: "Preview")
    render article
  end

  def create_json
    article = Article.new(title: "Autumn catalogue")
    if article.save
      render json: article, status: :created
    else
      render json: article.errors, status: :unprocessable_entity
    end
  end

  def create_other_article
    article = Article.new(title: "Winter catalogue")
    article.save
    unrelated = Article.new(title: "Other edition")
    render unrelated
  end
end
''',
    "app/controllers/catalogue_controller.rb": '''class CatalogueController < ApplicationController
  def refresh
    if request.get? # hit rails-get-branch-implicit-non-get-fallback
      render :preview
    else
      CatalogueEntry.update_all(needs_refresh: true)
      head :accepted
    end
  end

  def refresh_explicitly
    if request.get? || request.head?
      render :preview
    elsif request.post?
      CatalogueEntry.update_all(needs_refresh: true)
      head :accepted
    else
      head :method_not_allowed
    end
  end

  def refresh_with_independent_checks
    if request.get?
      render :preview
    elsif request.head?
      head :ok
    elsif request.post?
      CatalogueEntry.update_all(needs_refresh: true)
      head :accepted
    else
      head :method_not_allowed
    end
  end

  def harmless_display
    if request.get?
      render :preview
    else
      head :ok
    end
  end
end
''',
    "config/routes.rb": """Rails.application.routes.draw do
  match "/catalogue/refresh", to: "catalogue#refresh", via: [:get, :post]
  match "/catalogue/refresh_explicitly", to: "catalogue#refresh_explicitly", via: [:get, :post]
  match "/catalogue/refresh_separately", to: "catalogue#refresh_with_independent_checks", via: [:get, :post]
  get "/catalogue/status", to: "catalogue#harmless_display"
end
""",
    "app/models/catalogue_entry.rb": "class CatalogueEntry < ApplicationRecord\nend\n",
    "db/migrate/20261111000000_add_catalogue_references.rb": '''class AddCatalogueReferences < ActiveRecord::Migration[7.1]
  def change
    add_column :publications, :catalogue_id, :bigint # hit rails-migration-unindexed-reference-column
    add_column :publications, :primary_editor_id, :bigint
    add_index :publications, [:primary_editor_id, :published_at]
    add_column :publications, :secondary_editor_id, :bigint # hit rails-migration-unindexed-reference-column
    add_index :publications, [:published_at, :secondary_editor_id]
    add_reference :publications, :publisher, foreign_key: true
    add_column :publications, :page_count, :integer
  end
end
''',
    "app/models/publication.rb": '''class Publication < ApplicationRecord
  validates :catalogue_code, format: { with: /[A-Z]{3}[0-9]+/ } # hit rails-format-validation-incomplete-anchors
  validates_format_of :secondary_code, with: /\\A[A-Z]+$/ # hit rails-format-validation-incomplete-anchors
  validates_format_of :line_code, with: /^[A-Z]+$/, multiline: true
  validates :edition_code, format: { with: /\\A[A-Z]+\\z/ }
  validates :collector_code, format: { with: /\\A[A-Z]+\\Z/ }
  validates :regional_code, format: { with: ->(entry) { entry.region.matcher } }
end
''',
    "app/controllers/subscriptions_controller.rb": '''class SubscriptionsController < ApplicationController
  before_action :ensure_authenticated_subscription
  before_action :choose_timezone
  skip_before_action :ensure_authenticated_subscription, except: [:update] # hit rails-scoped-callback-skipped-by-default
  skip_before_action :ensure_authenticated_subscription, only: [:status]
  skip_before_action :choose_timezone, except: [:show]

  def update
    head :accepted
  end

  def status
    head :ok
  end

  def show
    head :ok
  end
end
''',
    "app/controllers/csrf_marker_controller.rb": '''class CsrfMarkerController < ActionController::Base
  skip_forgery_protection
end
''',
    "app/controllers/view_errors_controller.rb": '''class ViewErrorsController < ApplicationController
  def show_detailed_exceptions? # hit rails-controller-always-shows-detailed-exceptions
    true
  end
end

class QuietErrorsController < ApplicationController
  def show_detailed_exceptions?
    false
  end
end

class ConditionalErrorsController < ApplicationController
  def show_detailed_exceptions?
    request.local?
  end
end
''',
    "config/environments/production.rb": '''Rails.application.configure do
  config.consider_all_requests_local = true # hit rails-detailed-exceptions-enabled
end
''',
    "config/environments/development.rb": '''Rails.application.configure do
  config.consider_all_requests_local = true
end
''',
    "lib/unrelated.rb": '''class PublicationDefinition
  validates :catalogue_code, format: { with: /[A-Z]+/ }
  skip_before_action :ensure_authenticated_subscription, except: [:show]

  def show_detailed_exceptions?
    true
  end

  def import(record)
    record.save
    render record
  end

  def change
    add_column :publications, :catalogue_id, :bigint
  end
end
''',
}
