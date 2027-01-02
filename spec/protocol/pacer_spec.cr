require "../support/minitest_helper"

# The client's end of a session: a transport pair, the wire between them, and a
# clock the spec moves by hand.
private class PacerRig
  getter wire = IO::Memory.new
  getter now : Time::Instant
  @base : Time::Instant
  @elapsed = 0.seconds
  @key : Bytes

  def initialize
    key = Random::Secure.random_bytes(32)
    @sender = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)
    @key = key
    @base = Time.instant
    @now = @base
  end

  def advance(span : Time::Span) : Nil
    @elapsed += span
    @now = @base + @elapsed
  end

  def sender : AgeSh::Pacer::Send
    ->(tag : UInt8, payload : Bytes) do
      AgeSh::Framer.write_frame(@wire, @sender.send_padded(tag, payload))
    end
  end

  def clock : -> Time::Instant
    -> { @now }
  end

  # A pacer as the server runs it: a fixed 250 ms window, started by touch.
  def server_pacer(tick : Time::Span = 1.second) : AgeSh::Pacer
    AgeSh::Pacer.new(sender, -> { AgeSh::Pacer::SERVER_LINGER }, false, tick, clock)
  end

  # A pacer as the client runs it: its own data starts a window of `linger`.
  def client_pacer(linger : Time::Span = 1500.milliseconds, tick : Time::Span = 1.second) : AgeSh::Pacer
    AgeSh::Pacer.new(sender, -> { linger }, true, tick, clock)
  end

  # Everything sent so far, as the receiver's reader sees it.
  def records : Array({UInt8, String})
    io = IO::Memory.new(@wire.to_slice.dup)
    # A fresh receiver each time: it has to count from the first record.
    receiver = AgeSh::Transport::Session.new(@key, AgeSh::Transport::Role::Client)
    reader = AgeSh::RecordReader.new(receiver, io)
    dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
    result = [] of {UInt8, String}
    while record = reader.next(dst)
      result << {record[0], String.new(record[1])}
    end
    result
  end

  # The size of each frame on the wire, which is all an observer has.
  def frame_sizes : Array(Int32)
    bytes = @wire.to_slice
    sizes = [] of Int32
    offset = 0
    while offset < bytes.size
      length = IO::ByteFormat::BigEndian.decode(UInt32, bytes[offset, 4]).to_i
      sizes << length
      offset += 4 + length
    end
    sizes
  end
end

private def data_tag : UInt8
  AgeSh::Constants::TAG_DATA
end

private def chaff_tag : UInt8
  AgeSh::Constants::TAG_CHAFF
end

describe AgeSh::Pacer do
  it "sends the first input at once and pads 1 and 20 bytes to the same size" do
    rig = PacerRig.new
    pacer = rig.client_pacer

    pacer.submit_data("a".to_slice)
    assert_equal 1, rig.frame_sizes.size, "the first keystroke is not delayed"
    pacer.submit_data("b".to_slice)
    pacer.tick
    pacer.submit_data("0123456789abcdefghij".to_slice)
    pacer.tick

    sizes = rig.frame_sizes
    assert_equal 3, sizes.size
    assert_equal [sizes[0]], sizes.uniq
    assert_equal 128 + AgeSh::Transport::TAG_SIZE, sizes[0]
    assert_equal [{data_tag, "a"}, {data_tag, "b"}, {data_tag, "0123456789abcdefghij"}], rig.records
  end

  it "sends one smallest-bucket record per tick, chaff when nothing is pending" do
    rig = PacerRig.new
    pacer = rig.client_pacer
    pacer.submit_data("a".to_slice)
    5.times { pacer.tick }

    records = rig.records
    assert_equal [data_tag] + [chaff_tag] * 5, records.map(&.[0])
    assert_equal [128 + AgeSh::Transport::TAG_SIZE], rig.frame_sizes.uniq
  end

  it "shows an observer the same records for echo, no echo and the answer to chaff" do
    views = [true, false].map do |echo|
      rig = PacerRig.new
      pacer = rig.server_pacer
      pacer.touch
      pacer.submit_data("x".to_slice) if echo
      6.times do
        rig.advance(20.milliseconds)
        pacer.tick
      end
      rig.frame_sizes
    end

    assert_equal views[0], views[1]
    assert_equal 6, views[0].size
    assert_equal [128 + AgeSh::Transport::TAG_SIZE], views[0].uniq
  end

  it "holds the server window for 250 ms after the last record and then goes quiet" do
    rig = PacerRig.new
    pacer = rig.server_pacer
    pacer.touch
    rig.advance(200.milliseconds)
    pacer.tick
    pacer.touch # a later record extends the window
    rig.advance(200.milliseconds)
    pacer.tick
    assert_equal 2, rig.frame_sizes.size

    rig.advance(100.milliseconds)
    5.times { pacer.tick }
    assert_equal 2, rig.frame_sizes.size, "idle sends nothing"
  end

  it "sends nothing at all while idle" do
    rig = PacerRig.new
    pacer = rig.client_pacer
    10.times do
      rig.advance(1.second)
      pacer.tick
    end
    assert_equal 0, rig.frame_sizes.size
  end

  it "ends the client window after the linger and flushes what is still pending" do
    rig = PacerRig.new
    pacer = rig.client_pacer(1500.milliseconds)
    pacer.submit_data("a".to_slice)
    pacer.submit_data("b".to_slice) # pending for the next tick
    rig.advance(2.seconds)
    pacer.tick

    assert_equal [{data_tag, "a"}, {data_tag, "b"}], rig.records
    # Back to sending at once, which opens a new window.
    pacer.submit_data("c".to_slice)
    assert_equal 3, rig.records.size
    pacer.tick
    assert_equal chaff_tag, rig.records.last[0]
  end

  # The window can end while a tick is being written. Parking then would keep
  # the rest of the output back until the next key is pressed.
  it "does not go to sleep on data still pending when the window ends during a tick" do
    rig = PacerRig.new
    write = rig.sender
    late = AgeSh::Pacer::Send.new do |tag, payload|
      write.call(tag, payload)
      rig.advance(1.second)
    end
    pacer = AgeSh::Pacer.new(late, -> { AgeSh::Pacer::SERVER_LINGER }, false, 1.millisecond, rig.clock)
    # Started first, so that its fiber is parked and the touch wakes it once.
    pacer.start
    sleep 10.milliseconds
    pacer.touch
    2.times { pacer.submit_data(("x" * 100).to_slice) }
    sleep 50.milliseconds
    pacer.close

    assert_equal 200, rig.records.select { |tag, _| tag == data_tag }.sum(&.last.bytesize)
  end

  it "sends data that does not fit the smallest bucket at once, after what is pending" do
    rig = PacerRig.new
    pacer = rig.server_pacer
    pacer.touch
    pacer.submit_data("ab".to_slice)
    paste = "p" * 300
    pacer.submit_data(paste.to_slice)

    assert_equal [{data_tag, "ab"}, {data_tag, paste}], rig.records
    big = "q" * 5000
    pacer.submit_data(big.to_slice)
    assert_equal({data_tag, big}, rig.records.last)
  end

  it "keeps the order of data, resize, exit code and the end of the session" do
    rig = PacerRig.new
    pacer = rig.server_pacer
    pacer.touch
    pacer.submit_data("one".to_slice)
    pacer.submit_control(AgeSh::Constants::TAG_WINDOW_RESIZE, Bytes.new(8, 1_u8))
    pacer.submit_data("two".to_slice)
    pacer.submit_data("three".to_slice)
    assert_equal true, pacer.submit_control(AgeSh::Constants::TAG_EXIT_CODE, Bytes[7_u8], final: true)

    tags = rig.records.map { |record| {record[0], record[1].size} }
    assert_equal [{data_tag, 3}, {AgeSh::Constants::TAG_WINDOW_RESIZE, 8}, {data_tag, 8}, {AgeSh::Constants::TAG_EXIT_CODE, 1}], tags
    assert_equal "twothree", rig.records[2][1]
  end

  it "sends nothing after the last record of a session" do
    rig = PacerRig.new
    pacer = rig.server_pacer
    pacer.touch
    pacer.submit_control(AgeSh::Constants::TAG_EXIT_CODE, Bytes[0_u8], final: true)
    count = rig.records.size

    assert_equal false, pacer.submit_data("late".to_slice)
    assert_equal false, pacer.submit_control(AgeSh::Constants::TAG_WINDOW_RESIZE, Bytes.new(8))
    pacer.touch
    pacer.tick
    assert_equal count, rig.records.size
  end

  it "flushes pending data before the end of the session" do
    rig = PacerRig.new
    pacer = rig.client_pacer
    pacer.submit_data("a".to_slice)
    pacer.submit_data("bc".to_slice)
    pacer.submit_control(AgeSh::Constants::TAG_SESSION_END, Bytes.empty, final: true)

    assert_equal [{data_tag, "a"}, {data_tag, "bc"}, {AgeSh::Constants::TAG_SESSION_END, ""}], rig.records
  end

  it "blocks a reader when the pending room is full instead of queueing more" do
    rig = PacerRig.new
    pacer = rig.server_pacer(1.minute)
    pacer.touch
    chunk = Bytes.new(AgeSh::Pacer::SMALL, 65_u8)
    (AgeSh::Pacer::PENDING_CAP // AgeSh::Pacer::SMALL).times { pacer.submit_data(chunk) }
    assert_equal 0, rig.frame_sizes.size

    finished = Channel(Nil).new
    spawn do
      pacer.submit_data(chunk)
      finished.send(nil)
    end
    10.times { Fiber.yield }
    select
    when finished.receive
      flunk "the reader should be waiting for room"
    else
    end

    pacer.tick # one record leaves, which makes room
    select
    when finished.receive
    when timeout(5.seconds)
      flunk "the reader was never released"
    end
    assert_equal 1, rig.frame_sizes.size
  end

  it "releases a blocked reader when the pacer ends" do
    rig = PacerRig.new
    pacer = rig.server_pacer(1.minute)
    pacer.touch
    chunk = Bytes.new(AgeSh::Pacer::SMALL, 65_u8)
    (AgeSh::Pacer::PENDING_CAP // AgeSh::Pacer::SMALL).times { pacer.submit_data(chunk) }

    result = Channel(Bool).new
    spawn { result.send(pacer.submit_data(chunk)) }
    10.times { Fiber.yield }
    pacer.close

    select
    when released = result.receive
      assert_equal false, released
    when timeout(5.seconds)
      flunk "the reader was never released"
    end
  end

  it "keeps the order of typing and resizes that race a running tick fiber" do
    rig = PacerRig.new
    pacer = AgeSh::Pacer.new(rig.sender, -> { 1.minute }, true, 1.millisecond)
    pacer.start

    turn = Channel(Nil).new
    done = Channel(Nil).new
    expected = String.build do |io|
      20.times { |i| io << "k#{i}" << "|" }
    end
    spawn do
      20.times do |i|
        pacer.submit_data("k#{i}".to_slice)
        turn.send(nil)
        turn.receive
      end
      done.send(nil)
    end
    spawn do
      20.times do
        turn.receive
        pacer.submit_control(AgeSh::Constants::TAG_WINDOW_RESIZE, "|".to_slice)
        turn.send(nil)
      end
    end
    select
    when done.receive
    when timeout(10.seconds)
      flunk "the fibers did not finish"
    end
    pacer.submit_control(AgeSh::Constants::TAG_SESSION_END, Bytes.empty, final: true)

    seen = String.build do |io|
      rig.records.each do |tag, text|
        io << text if tag == data_tag || tag == AgeSh::Constants::TAG_WINDOW_RESIZE
      end
    end
    assert_equal expected, seen
    assert_equal true, pacer.join(5.seconds)
  end

  it "ends its fiber on close, on the last record, and when a send fails" do
    rig = PacerRig.new
    closed = AgeSh::Pacer.new(rig.sender, -> { 1.minute }, true, 1.millisecond)
    closed.start
    closed.submit_data("a".to_slice)
    closed.close
    assert_equal true, closed.join(5.seconds)

    last = AgeSh::Pacer.new(rig.sender, -> { 1.minute }, true, 1.millisecond)
    last.start
    last.submit_data("a".to_slice)
    last.submit_control(AgeSh::Constants::TAG_SESSION_END, Bytes.empty, final: true)
    assert_equal true, last.join(5.seconds)

    idle = AgeSh::Pacer.new(rig.sender, -> { 1.minute }, true, 1.millisecond)
    idle.start
    idle.close
    assert_equal true, idle.join(5.seconds)

    calls = 0
    failing = AgeSh::Pacer.new(
      ->(_tag : UInt8, _payload : Bytes) { calls += 1; raise IO::Error.new("socket closed") if calls > 1; nil },
      -> { 1.minute }, true, 1.millisecond)
    failing.start
    failing.submit_data("a".to_slice)
    assert_equal true, failing.join(5.seconds)
    assert_equal false, failing.submit_data("b".to_slice)
  end

  it "stops sending when closed, even for a client that keeps sending chaff" do
    rig = PacerRig.new
    pacer = AgeSh::Pacer.new(rig.sender, -> { 250.milliseconds }, false, 1.millisecond)
    pacer.start
    20.times { pacer.touch; Fiber.yield }
    pacer.close
    assert_equal true, pacer.join(5.seconds)
    count = rig.frame_sizes.size
    pacer.touch
    10.times { Fiber.yield }
    assert_equal count, rig.frame_sizes.size
  end

  it "notes input and closes without waiting for a write that a slow peer holds" do
    entered = Channel(Nil).new
    release = Channel(Nil).new
    blocking = ->(_tag : UInt8, _payload : Bytes) { entered.send(nil); release.receive; nil }
    pacer = AgeSh::Pacer.new(blocking, -> { 250.milliseconds }, false)
    writer_done = Channel(Nil).new
    spawn do
      pacer.submit_data("stuck".to_slice)
      writer_done.send(nil)
    end
    entered.receive # a write is now in progress and holds the send lock

    finished = Channel(Nil).new
    spawn do
      pacer.touch
      pacer.close
      finished.send(nil)
    end
    select
    when finished.receive
    when timeout(5.seconds)
      flunk "touch or close waited for the stuck write"
    end

    release.send(nil)
    writer_done.receive
  end

  it "draws the client window from 1 to 2 seconds" do
    spans = Array.new(300) { AgeSh::Pacer.client_linger }
    assert spans.all? { |span| span >= 1.second && span <= 2.seconds }
    assert spans.uniq.size > 1
  end

  it "zeroizes its keystroke buffers on wipe" do
    rig = PacerRig.new
    view = PacerView.new(rig.sender, -> { 1500.milliseconds }, true, 1.second, rig.clock)
    view.submit_data("a".to_slice)      # sent at once, opens the window
    view.submit_data("secret".to_slice) # waits in the pending buffer
    view.tick                           # moved into the send buffer

    pending = view.pending
    out_buf = view.out_buf
    refute pending.all?(&.zero?), "the spec must start from buffers that hold data"
    refute out_buf.all?(&.zero?), "the spec must start from buffers that hold data"

    view.close
    view.wipe

    assert pending.all?(&.zero?), "pending keystroke bytes must not outlive the session"
    assert out_buf.all?(&.zero?), "sent keystroke bytes must not outlive the session"
  end
end

# Reads the pacer's two keystroke buffers so the spec can see `wipe` overwrite
# them; the pacer itself never hands them out.
private class PacerView < AgeSh::Pacer
  def pending : Bytes
    @pending
  end

  def out_buf : Bytes
    @out
  end
end
