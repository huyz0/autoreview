class PostsController < ApplicationController
  protect_from_forgery with: :exception

  def skip_forgery_protection
    super
  end

  def show
    audit(skip_forgery_protection)
  end
end

class UnrelatedCommand
  skip_forgery_protection
end
