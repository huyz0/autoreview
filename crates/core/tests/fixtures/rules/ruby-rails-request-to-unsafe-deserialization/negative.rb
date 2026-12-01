class ImportsController < ActionController::Base
  def create(params:)
    Marshal.load(params[:trusted_document])
    Marshal.load(ENV.fetch('IMPORT_DEFAULT'))
    Psych.safe_load(self.params[:document])
  end
end
