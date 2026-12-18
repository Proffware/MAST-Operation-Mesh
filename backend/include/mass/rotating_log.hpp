#pragma once

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <streambuf>
#include <string>

namespace mass::logging {

class RotatingFileTee {
public:
    explicit RotatingFileTee(
        const std::string& path,
        std::size_t max_bytes = 10 * 1024 * 1024,
        int max_backups = 3)
        : path_(path),
          max_bytes_(std::max<std::size_t>(max_bytes, 1024)),
          max_backups_(std::max(max_backups, 1)) {
        if (path_.empty()) return;

        std::error_code ec;
        const std::filesystem::path fspath(path_);
        if (!fspath.parent_path().empty()) {
            std::filesystem::create_directories(fspath.parent_path(), ec);
        }
        if (std::filesystem::exists(fspath, ec) && !ec) {
            const auto sz = std::filesystem::file_size(fspath, ec);
            if (!ec) current_size_ = static_cast<std::size_t>(sz);
        }
        ofs_.open(fspath, std::ios::binary | std::ios::app);
        if (!ofs_.is_open()) return;

        orig_cout_ = std::cout.rdbuf();
        orig_cerr_ = std::cerr.rdbuf();
        cout_buf_ = std::make_unique<TeeBuf>(orig_cout_, this);
        cerr_buf_ = std::make_unique<TeeBuf>(orig_cerr_, this);
        std::cout.rdbuf(cout_buf_.get());
        std::cerr.rdbuf(cerr_buf_.get());
        attached_ = true;
    }

    ~RotatingFileTee() {
        detach();
    }

    RotatingFileTee(const RotatingFileTee&) = delete;
    RotatingFileTee& operator=(const RotatingFileTee&) = delete;

    void detach() {
        if (!attached_) return;
        std::cout.flush();
        std::cerr.flush();
        if (orig_cout_) std::cout.rdbuf(orig_cout_);
        if (orig_cerr_) std::cerr.rdbuf(orig_cerr_);
        attached_ = false;
        std::lock_guard<std::mutex> lock(mu_);
        if (ofs_.is_open()) {
            ofs_.flush();
            ofs_.close();
        }
    }

    bool is_open() const {
        std::lock_guard<std::mutex> lock(mu_);
        return ofs_.is_open();
    }

private:
    class TeeBuf final : public std::streambuf {
    public:
        TeeBuf(std::streambuf* console_buf, RotatingFileTee* owner)
            : console_buf_(console_buf), owner_(owner) {}

    protected:
        int_type overflow(int_type ch) override {
            if (traits_type::eq_int_type(ch, traits_type::eof())) {
                return traits_type::not_eof(ch);
            }
            const char c = traits_type::to_char_type(ch);
            if (console_buf_) {
                console_buf_->sputc(c);
            }
            if (owner_) {
                owner_->write_bytes(&c, 1);
            }
            return ch;
        }

        std::streamsize xsputn(const char* s, std::streamsize n) override {
            if (n <= 0) return 0;
            if (console_buf_) {
                console_buf_->sputn(s, n);
            }
            if (owner_) {
                owner_->write_bytes(s, static_cast<std::size_t>(n));
            }
            return n;
        }

        int sync() override {
            const int rc = console_buf_ ? console_buf_->pubsync() : 0;
            if (owner_) owner_->flush_file();
            return rc;
        }

    private:
        std::streambuf* console_buf_ = nullptr;
        RotatingFileTee* owner_ = nullptr;
    };

    void write_bytes(const char* data, std::size_t n) {
        if (!data || n == 0) return;
        std::lock_guard<std::mutex> lock(mu_);
        if (!ofs_.is_open()) return;
        if (current_size_ + n > max_bytes_ && current_size_ > 0) {
            rotate_locked();
        }
        ofs_.write(data, static_cast<std::streamsize>(n));
        ofs_.flush();
        current_size_ += n;
    }

    void flush_file() {
        std::lock_guard<std::mutex> lock(mu_);
        if (ofs_.is_open()) ofs_.flush();
    }

    void rotate_locked() {
        if (ofs_.is_open()) {
            ofs_.flush();
            ofs_.close();
        }
        std::error_code ec;
        const std::string oldest = path_ + "." + std::to_string(max_backups_);
        std::filesystem::remove(std::filesystem::path(oldest), ec);
        for (int i = max_backups_; i >= 2; --i) {
            const std::filesystem::path src(path_ + "." + std::to_string(i - 1));
            const std::filesystem::path dst(path_ + "." + std::to_string(i));
            if (std::filesystem::exists(src, ec)) {
                std::filesystem::rename(src, dst, ec);
            }
        }
        const std::filesystem::path base_p(path_);
        if (std::filesystem::exists(base_p, ec)) {
            std::filesystem::rename(base_p, std::filesystem::path(path_ + ".1"), ec);
        }
        ofs_.open(base_p, std::ios::binary | std::ios::trunc);
        current_size_ = 0;
    }

    std::string path_;
    std::size_t max_bytes_;
    int max_backups_;
    mutable std::mutex mu_;
    std::ofstream ofs_;
    std::size_t current_size_ = 0;
    std::streambuf* orig_cout_ = nullptr;
    std::streambuf* orig_cerr_ = nullptr;
    std::unique_ptr<TeeBuf> cout_buf_;
    std::unique_ptr<TeeBuf> cerr_buf_;
    bool attached_ = false;
};

} // namespace mass::logging
