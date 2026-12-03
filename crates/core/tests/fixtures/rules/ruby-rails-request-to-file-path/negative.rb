class DownloadsController < ActionController::Base
  def download
    send_file('/srv/documents/guide.pdf', filename: params[:name])
    File.write('/srv/documents/note', params[:body])
    IO.open(params[:descriptor])
  end
end
