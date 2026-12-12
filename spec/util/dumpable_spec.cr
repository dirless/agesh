require "../support/minitest_helper"

describe AgeSh::Dumpable do
  it "clears the dumpable flag" do
    {% if flag?(:linux) %}
      assert AgeSh::Dumpable.disable
      assert_equal 0, AgeSh::Dumpable.current
    {% else %}
      assert AgeSh::Dumpable.disable
    {% end %}
  end
end
