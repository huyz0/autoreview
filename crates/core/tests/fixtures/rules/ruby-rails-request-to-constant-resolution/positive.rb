class CatalogController < ActionController::Base
  def show
    kind = params[:kind]
    kind.classify.constantize
  end
end
