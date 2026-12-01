class PreviewController < ApplicationController
  def show
    render template: "preview", locals: { title: params[:title] }
  end

  def fixed
    render inline: "Preview", locals: { title: params[:title] }
  end
end

class UnrelatedCommand
  def call
    render inline: params[:preview]
  end
end
