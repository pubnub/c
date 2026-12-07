# frozen_string_literal: true

require_relative '../lib/arithmetic'

RSpec.describe Arithmetic do
  it 'adds integers' do
    expect(described_class.add(2, 3)).to eq(5)
  end
end
