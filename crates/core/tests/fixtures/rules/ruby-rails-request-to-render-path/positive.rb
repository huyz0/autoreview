class DocumentsController < ActionController::Base
  def show
    path = params[:path]
    self.render(status: 404, file: path)
  end
end
