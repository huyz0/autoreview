class DownloadsController < ActionController::Base
  def download
    path = params.fetch(:file)
    self.send_file(path, filename: 'document.pdf')
  end
end
