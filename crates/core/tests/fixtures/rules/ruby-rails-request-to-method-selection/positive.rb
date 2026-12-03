class CatalogController < ActionController::Base
  def show
    operation = params[:view]
    operation.to_sym.to_proc.call(Product)
  end
end
