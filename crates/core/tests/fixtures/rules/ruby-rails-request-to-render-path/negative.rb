class DocumentsController < ActionController::Base
  def show
    render('/documents/guide', locals: { file: params[:name] })
    render({ file: '/srv/documents/guide.txt', status: params[:status] })
    render plain: params[:body]
  end
end
