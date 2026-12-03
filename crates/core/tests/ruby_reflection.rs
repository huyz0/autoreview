use autoreview_core::run_dataflow_check;
use autoreview_test_support::init_repo;

const CLASS_RULE: &str = "ruby-rails-request-to-constant-resolution";
const METHOD_RULE: &str = "ruby-rails-request-to-method-selection";

#[test]
fn rails_reflection_keeps_receiver_and_method_arguments_separate() {
    let source = r#"class ProductsController < ApplicationController
  def dynamic_class
    kind = params[:kind]
    klass = kind.classify.constantize
    klass.name
  end

  def dynamic_method
    record = Product.new
    operation = params[:operation]
    record.method(operation).()
    operation.to_sym.to_proc.call(record)
    record.tap(&operation.to_sym)
  end

  def other_inputs
    cookies[:kind].classify.constantize
    Product.method(request.env["HTTP_VIEW"])
  end

  def clean
    key = params[:kind]
    fixed = {"product" => Product}[key]
    fixed.name
    key = "Product"
    key.classify.constantize
    Product.method(:summary).call(params[:argument])
    :summary.to_proc.call(params[:record])
    Product.tap(&"summary".to_sym)
    params[:item].length.to_s.constantize
    cookies.signed[:kind].classify.constantize
    Product.method(cookies.encrypted[:view])
  end
end

class NonController
  def helper(params)
    params[:kind].classify.constantize
    params[:operation].to_sym.to_proc.call(Product)
  end
end

class CustomizedController < ActionController::Base
  def method(value)
    value
  end

  def show
    self.method(params[:label])
  end
end
"#;
    let path = "app/controllers/products_controller.rb";
    let workspace = init_repo(&[(path, source)]);
    let mut hits: Vec<_> = run_dataflow_check(workspace.path(), &[path.into()], &[])
        .into_iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id?;
            matches!(id.as_str(), CLASS_RULE | METHOD_RULE)
                .then_some((id, finding.location.range.start_line))
        })
        .collect();
    hits.sort();
    assert_eq!(
        hits,
        [
            (CLASS_RULE.to_owned(), 4),
            (CLASS_RULE.to_owned(), 17),
            (METHOD_RULE.to_owned(), 11),
            (METHOD_RULE.to_owned(), 12),
            (METHOD_RULE.to_owned(), 13),
            (METHOD_RULE.to_owned(), 18),
        ]
    );
}
