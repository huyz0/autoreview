class PreviewController < ApplicationController
  def direct
    render inline: params[:preview]
  end
end
