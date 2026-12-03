class CatalogController < ActionController::Base
  def show
    Product.method(:summary)
    :summary.to_proc.call(Product)
  end
end
