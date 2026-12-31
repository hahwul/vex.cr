require "./spec_helper"

describe Vex::Document do
  it "reuses package data only for the duration of one lookup" do
    doc = Vex::Document.new("urn:test")
    product = Vex::Product.new("pkg:generic/item?arch=x86")
    child = Vex::Subcomponent.new("pkg:generic/lib")
    product.subcomponents = [child]
    id = "CVE-2025-1000"
    2.times do |i|
      doc.add_statement(Vex::Statement.new(Vex::Status::Fixed, Vex::Vulnerability.new(id), [product], version: i + 1))
    end
    query = "pkg:generic/item@1?arch=x86"
    children = ["pkg:generic/lib@1"]
    doc.find_statements(query, id, children).size.should eq(2)
    doc.effective_statement(query, id, children).try(&.version).should eq(2)
    child.id = "pkg:generic/other"
    doc.find_statements(query, id, children).should be_empty
    product.id = "pkg:generic/item?arch=arm"
    doc.effective_statement(query, id).should be_nil
    product.id = "pkg:"
    doc.find_statements("pkg:", id).size.should eq(2)
    doc.find_statements(query, id).should be_empty
  end
end
