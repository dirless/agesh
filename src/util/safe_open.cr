module AgeSh
  # Opens a file whose ownership and mode decide whether it is trusted, so that
  # the caller can check and read one descriptor instead of looking the path up
  # twice.
  module SafeOpen
    # O_NOFOLLOW refuses a link planted at the path. O_NONBLOCK keeps a FIFO
    # with no writer from holding the open forever, and O_NOCTTY keeps a
    # terminal device from becoming the controlling one. None of them changes
    # how a regular file is read; the caller still has to require one.
    FLAGS = LibC::O_RDONLY | LibC::O_NOFOLLOW | LibC::O_NONBLOCK | LibC::O_NOCTTY | LibC::O_CLOEXEC

    # The same refusals for a file that is only there to be locked, which is
    # created when it is missing.
    LOCK_FLAGS = LibC::O_RDWR | LibC::O_CREAT | LibC::O_NOFOLLOW | LibC::O_NONBLOCK | LibC::O_NOCTTY | LibC::O_CLOEXEC

    # The open descriptor, which the caller closes, or the reason there is none.
    def self.lock_file(path : String, mode : Int32) : IO::FileDescriptor | Errno
      fd = LibC.open(path, LOCK_FLAGS, LibC::ModeT.new(mode))
      fd < 0 ? Errno.value : IO::FileDescriptor.new(fd)
    end

    # The open descriptor, which the caller closes, or the reason there is none.
    def self.read_only(path : String) : IO::FileDescriptor | Errno
      fd = LibC.open(path, FLAGS)
      fd < 0 ? Errno.value : IO::FileDescriptor.new(fd)
    end
  end
end
