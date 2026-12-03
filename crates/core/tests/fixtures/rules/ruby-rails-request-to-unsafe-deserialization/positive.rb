class ImportsController < ActionController::Base
  def create
    payload = request.env['HTTP_X_IMPORT']
    Oj.object_load(payload)
  end
end
