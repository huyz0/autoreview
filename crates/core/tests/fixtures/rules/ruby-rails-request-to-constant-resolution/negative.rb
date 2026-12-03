class CatalogController < ActionController::Base
  def show
    "Product".classify.constantize
  end
end
