module AgeSh
  # Publishes a file by writing it to a temporary name in the target's own
  # directory and renaming it into place, so a reader never sees a half-written
  # secret or pin. The temporary file is created O_EXCL (through `File.tempfile`),
  # so a link planted at the temp name cannot be written through, and it carries
  # the target's final mode from the moment it exists.
  module AtomicWrite
    # Writes `content` to `path` with mode `mode`. The temporary file is named
    # with `temp_prefix` and placed in the same directory as `path`, so the
    # rename is atomic within one filesystem. The temporary file is closed and
    # removed even if the write or the rename fails part-way.
    def self.write(path : String, content : String, mode : Int32, temp_prefix : String) : Nil
      dir = File.dirname(path)
      temp = File.tempfile(temp_prefix, ".tmp", dir: dir)
      temp_path = temp.path
      begin
        # Set the mode before the content exists. `mkstemp` creates the file
        # 0600 whatever the target mode is, so this is the earliest the intended
        # mode can be applied, and the fsync below makes it durable together
        # with the content.
        temp.chmod(mode)
        temp.print(content)
        temp.flush
        temp.fsync
        File.rename(temp_path, path)
        # Make the rename itself durable, so a crash cannot leave the target
        # missing once the power is back.
        fsync_directory(dir)
      ensure
        # Close even on failure, so a partial write does not leak a descriptor.
        temp.close
        # After a successful rename the temp path is gone, so this only removes
        # the temp file when the write or the rename failed before it landed.
        File.delete(temp_path) if File.exists?(temp_path)
      end
    end

    # fsyncs the directory that holds the target so the rename that published
    # it survives a power loss. Linux only: elsewhere the rename is still
    # atomic, and directory fsync has different semantics, so it is left to the
    # platform rather than forced.
    private def self.fsync_directory(dir : String) : Nil
      {% if flag?(:linux) %}
        # Linux's O_DIRECTORY, which Crystal's lib_c binding does not define.
        # Opening the directory read-only already fails on anything that is not
        # a directory, so this is belt-and-braces.
        o_directory = 0o200000
        fd = LibC.open(dir, LibC::O_RDONLY | o_directory | LibC::O_CLOEXEC)
        if fd < 0
          errno = Errno.value
          raise File::Error.new("cannot open directory for sync (#{errno.message})", file: dir)
        end
        begin
          rc = LibC.fsync(fd)
          unless rc == 0
            errno = Errno.value
            raise File::Error.new("cannot fsync directory (#{errno.message})", file: dir)
          end
        ensure
          LibC.close(fd)
        end
      {% end %}
    end
  end
end
