/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file features/files.hpp
 * @brief File sharing: @c Client::send_file, @c list_files, @c delete_file, @c download_file,
 *        @c publish_file_message and @c get_file_url with their options and owning results
 *        (@c PUBNUB_ENABLE_FILES).
 *
 * Every result is an owning value copied out of the C future before it is released, so it has no
 * tie to the @c Client or the request slot and may outlive both. @c delete_file has no C result
 * accessor, so its result is an empty class.
 *
 * Accessor lifetime follows the rule of the presence header: accessors return a const reference on
 * an lvalue and the element by value on an rvalue.
 *
 * Encrypted files: when the context has a crypto module, the C layer encrypts the file bytes of
 * @c send_file before the upload and the file message of @c send_file and @c publish_file_message
 * before publishing, and it decrypts the bytes of @c download_file. The wrapper adds nothing to
 * that. @c DownloadFileResult::decrypted() tells whether the bytes were decrypted; when
 * decryption fails, or the data is not encrypted, the raw bytes are returned.
 *
 * Memory: @c download_file holds the whole file in the C slot until the result is copied, then in
 * the owning @c std::vector, so peak memory is about twice the file size. @c send_file copies the
 * caller's bytes once (see @c SendFileOptions).
 */

/*
 * Verified against src/features/files (the C layer is the contract):
 *
 * send_file data buffer. files_api.c (send_file_copy_opts) stores the caller's
 * pointer in the per-request state without a copy (state->data = opts->data).
 * It is read only by the callback of the first step (files_send.c,
 * pn_file_send_on_generate_complete: the optional encryption, pn_file_multipart_size,
 * pn_file_multipart_encode), which copies it into the multipart body; the later
 * steps (upload, publish) and the cleanup (pn_file_send_state_cleanup, which
 * frees only the encrypted and the path-loaded buffers) never touch it again.
 * The C header nevertheless documents the buffer as valid until the future is
 * ready, and the callback runs on the SDK thread at an unpredictable time after
 * the call, also after the issuing Future was destroyed (releasing an in-flight
 * request does not abort it). The wrapper therefore copies the bytes into a
 * detail::Keepalive owned by the Future (see future.hpp), so no state of the
 * caller is ever read after send_file returns. A dropped Future cancels the
 * request and waits (release_keeping in future.hpp). The C readiness gate and
 * pubnub_async both belong to the last step of the chain only (the request is
 * marked multi_step, files_api.c; pn_request_finish_multi_step, future.c), so
 * they are a completion signal for the whole operation: await() and then()
 * use them directly, and then() hands the copy to its callable block. All
 * other send_file strings are copied by C
 * (pn_strdup) or used only during the call; the optional file_path bytes are
 * loaded and freed by C (state->loaded_file_data).
 *
 * Moved-from Client: PUBNUB_ERR_NOT_INITIALIZED is reported before the
 * arguments are checked, so it wins over PUBNUB_ERR_INVALID_ARGUMENT.
 */

#ifndef PUBNUB_CPP_FEATURES_FILES_HPP
#define PUBNUB_CPP_FEATURES_FILES_HPP

#include "pubnub/config.h"

#if PUBNUB_ENABLE_FILES

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <utility>
#include <vector>

#include "pubnub/error.h"
#include "pubnub/features/files.h"
#include "pubnub/future.h"

#include "pubnub/cpp/client.hpp"
#include "pubnub/cpp/detail/callback_store.hpp"
#include "pubnub/cpp/detail/keepalive.hpp"
#include "pubnub/cpp/future.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/**
 * @brief Options of @c Client::send_file (mirror of @c pubnub_send_file_opts_t).
 *
 * The call is a composed operation: it asks for an upload URL, uploads the bytes and publishes a
 * file message, all driven by the SDK thread.
 *
 * Ownership: every field is borrowed for the call only. The file bytes are copied once into
 * memory the returned @c Future owns until the operation ends, so @c data may be freed or reused
 * as soon as @c send_file returns, and the @c Future may be moved while the operation runs.
 * Destroying it first cancels the operation and waits until the SDK is done with the copy.
 * Strings are copied by the C layer.
 *
 * Text views: a null view passes @c NULL and a non-null empty view passes @c "" (never read).
 * The C layer reads every string as a C string, so a non-empty view must be NUL-terminated.
 * @c channel is required and non-empty; one of @c file_name and @c file_path is required.
 *
 * Data: @c data / @c data_size describe the bytes. A null @c data with a non-zero @c data_size is
 * invalid unless @c file_path is set. With @c file_path set and a null @c data the C layer loads
 * the file through the platform provider (@c PUBNUB_ERR_NOT_SUPPORTED when it has no file loader)
 * and derives @c file_name from the path when that is null; a non-null @c data wins over
 * @c file_path, as in C. A non-null @c data with size 0 sends an empty file.
 */
struct SendFileOptions {
    /** Target channel (required). */
    StringView channel;
    /** Requested file name; the server may assign another one (required without @c file_path). */
    StringView file_name;
    /** File bytes; copied by the call. */
    const std::uint8_t* data = nullptr;
    /** Number of bytes at @c data. */
    std::size_t data_size = 0;
    /** MIME type; null selects @c "application/octet-stream". */
    StringView content_type;
    /** Raw JSON text attached to the file message; must be valid JSON when set. */
    StringView message;
    /** Raw JSON text of the stream-filter metadata of the file message. */
    StringView meta;
    /** User-defined message type label (the C layer documents 3-50 characters). */
    StringView custom_message_type;
    /** Persist the file message (default); false skips persistence. */
    bool store = true;
    /** Hours to keep the message; 0 is the account default. Not sent when @c store is false. */
    unsigned int ttl = 0;
    /** Upload timeout in milliseconds; 0 uses the SDK default (5 minutes). */
    std::uint32_t upload_timeout_ms = 0;
    /** Timeout of the generate-url and publish steps in milliseconds; 0 uses the context's. */
    std::uint32_t timeout_ms = 0;
    /** Filesystem path to load the bytes from when @c data is null. */
    StringView file_path;
};

/** Options of @c Client::list_files (mirror of @c pubnub_list_files_opts_t); borrowed. */
struct ListFilesOptions {
    /** Target channel (required). */
    StringView channel;
    /** Maximum files per page (1-100); 0 is the server default of 100. */
    int limit = 0;
    /** Pagination token of a previous page; null fetches the first page. */
    StringView next;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** Options of @c Client::delete_file (mirror of @c pubnub_delete_file_opts_t); borrowed. */
struct DeleteFileOptions {
    /** Target channel (required). */
    StringView channel;
    /** File identifier (required). */
    StringView file_id;
    /** File name (required). */
    StringView file_name;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** Options of @c Client::download_file (mirror of @c pubnub_download_file_opts_t); borrowed. */
struct DownloadFileOptions {
    /** Target channel (required). */
    StringView channel;
    /** File identifier (required). */
    StringView file_id;
    /** File name (required). */
    StringView file_name;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::publish_file_message (mirror of
 *        @c pubnub_publish_file_message_opts_t); borrowed for the call.
 *
 * Use it to (re-)publish the message of a file whose upload succeeded but whose
 * publish step failed.
 */
struct PublishFileMessageOptions {
    /** Target channel (required). */
    StringView channel;
    /** File identifier of the earlier upload (required). */
    StringView file_id;
    /** File name of the earlier upload (required). */
    StringView file_name;
    /** Raw JSON text attached to the file message. */
    StringView message;
    /** Raw JSON text of the stream-filter metadata. */
    StringView meta;
    /** User-defined message type label (the C layer documents 3-50 characters). */
    StringView custom_message_type;
    /** Persist the message (default); false sends @c store=0. */
    bool store = true;
    /** Hours to keep the message; 0 is the account default. Not sent when @c store is false. */
    unsigned int ttl = 0;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** Options of @c Client::get_file_url (mirror of @c pubnub_get_file_url_opts_t); borrowed. */
struct GetFileUrlOptions {
    /** Target channel (required). */
    StringView channel;
    /** File identifier (required). */
    StringView file_id;
    /** File name (required). */
    StringView file_name;
};

/**
 * @brief Result of a completed @c Client::send_file: all three steps succeeded.
 *
 * When the upload succeeds but the publish step fails the future reports an error and this class
 * is not produced (a @c Result carries no value then). The file exists on the server under the
 * id and name that the C accessor still returns: read them with
 * @c pubnub_send_file_result(future.native_handle()) after @c Future::is_ready() and before
 * @c await() / @c then(), and call @c publish_file_message with them.
 */
class SendFileResult {
  public:
    /** A result built from the three values the C accessor returns. */
    SendFileResult(std::string id, std::string name, std::string timetoken)
        : id_(std::move(id)), name_(std::move(name)),
          timetoken_(std::move(timetoken))
    {
    }

    /** Server-assigned file identifier. */
    const std::string& id() const& noexcept
    {
        return id_;
    }

    /** Rvalue form: the value, so it does not dangle on a temporary. */
    std::string id() &&
    {
        return std::move(id_);
    }

    /** Final file name; may differ from the requested one. */
    const std::string& name() const& noexcept
    {
        return name_;
    }

    /** Rvalue form: the value, so it does not dangle on a temporary. */
    std::string name() &&
    {
        return std::move(name_);
    }

    /** Timetoken of the published file message (decimal text). */
    const std::string& timetoken() const& noexcept
    {
        return timetoken_;
    }

    /** Rvalue form: the value, so it does not dangle on a temporary. */
    std::string timetoken() &&
    {
        return std::move(timetoken_);
    }

  private:
    std::string id_;
    std::string name_;
    std::string timetoken_;
};

/** Metadata of one listed file (@c pubnub_file_info_t); a plain value, all fields owned. */
struct FileInfo {
    /** File identifier. */
    std::string id;
    /** File name. */
    std::string name;
    /** Size in bytes. */
    std::uint32_t size = 0;
    /** ISO 8601 creation timestamp. */
    std::string created;
};

/** Result of @c Client::list_files: one page of file metadata. */
class ListFilesResult {
  public:
    /** An empty last page. */
    ListFilesResult() = default;

    /** A page of @p files with the token of the next one (empty on the last page). */
    ListFilesResult(std::vector<FileInfo> files, std::string next)
        : files_(std::move(files)), next_(std::move(next))
    {
    }

    /** Number of files in this page. */
    std::size_t file_count() const noexcept
    {
        return files_.size();
    }

    /** File at @p index; an empty value when out of range (as the C accessor). */
    const FileInfo& file(std::size_t index) const& noexcept
    {
        static const FileInfo empty;
        return index < files_.size() ? files_[index] : empty;
    }

    /** Rvalue form: the element by value, so it does not dangle on a temporary. */
    FileInfo file(std::size_t index) &&
    {
        return index < files_.size() ? std::move(files_[index]) : FileInfo();
    }

    /** All files of the page. */
    const std::vector<FileInfo>& files() const& noexcept
    {
        return files_;
    }

    /** Rvalue form: the vector by value, so a range-for over a temporary is safe. */
    std::vector<FileInfo> files() &&
    {
        return std::move(files_);
    }

    /** Token of the next page; empty on the last page. */
    const std::string& next() const& noexcept
    {
        return next_;
    }

    /** Rvalue form: the value, so it does not dangle on a temporary. */
    std::string next() &&
    {
        return std::move(next_);
    }

  private:
    std::vector<FileInfo> files_;
    std::string           next_;
};

/** Result of @c Client::delete_file. The C API has no result accessor. */
class DeleteFileResult {};

/** Result of @c Client::download_file: the file bytes, copied out of the slot. */
class DownloadFileResult {
  public:
    /** An empty, undecrypted file. */
    DownloadFileResult() = default;

    /** A file of @p data; @p decrypted tells whether the C layer decrypted it. */
    DownloadFileResult(std::vector<std::uint8_t> data, bool decrypted)
        : data_(std::move(data)), decrypted_(decrypted)
    {
    }

    /** The bytes (decrypted when a crypto module is configured and decryption succeeded). */
    const std::vector<std::uint8_t>& data() const& noexcept
    {
        return data_;
    }

    /** Rvalue form: the vector by value, so it does not dangle on a temporary. */
    std::vector<std::uint8_t> data() &&
    {
        return std::move(data_);
    }

    /** Number of bytes. */
    std::size_t size() const noexcept
    {
        return data_.size();
    }

    /** True when the C layer decrypted the content; false for raw bytes. */
    bool decrypted() const noexcept
    {
        return decrypted_;
    }

  private:
    std::vector<std::uint8_t> data_;
    bool                      decrypted_ = false;
};

/** Result of @c Client::publish_file_message. */
class PublishFileMessageResult {
  public:
    /** A result holding @p timetoken. */
    explicit PublishFileMessageResult(std::string timetoken)
        : timetoken_(std::move(timetoken))
    {
    }

    /** Timetoken of the published file message (decimal text). */
    const std::string& timetoken() const& noexcept
    {
        return timetoken_;
    }

    /** Rvalue form: the value, so it does not dangle on a temporary. */
    std::string timetoken() &&
    {
        return std::move(timetoken_);
    }

  private:
    std::string timetoken_;
};

namespace detail {

/** Copy of the caller's file bytes that outlives the call (see the file comment). */
class FileBytes final : public Keepalive {
  public:
    /** Copies @p size bytes; @c nullptr when the allocation fails (no exception). */
    static std::unique_ptr<FileBytes> create(const std::uint8_t* data,
                                             std::size_t         size)
    {
        std::unique_ptr<FileBytes> copy(new (std::nothrow) FileBytes());
        if (!copy) {
            return copy;
        }
        if (size != 0) {
            copy->bytes_ = new (std::nothrow) std::uint8_t[size];
            if (copy->bytes_ == nullptr) {
                copy.reset();
                return copy;
            }
            std::memcpy(copy->bytes_, data, size);
        }
        return copy;
    }

    ~FileBytes() override
    {
        delete[] bytes_;
    }

    /** Non-null even for an empty copy, because C reads a null pointer as "no data". */
    const std::uint8_t* data() const noexcept
    {
        static const std::uint8_t empty = 0;
        return bytes_ != nullptr ? bytes_ : &empty;
    }

  private:
    FileBytes() = default;

    std::uint8_t* bytes_ = nullptr;
};

/** Extractor for @c Future<SendFileResult>: copies id, name and timetoken before release. */
inline SendFileResult extract_send_file_result(pubnub_future_t future)
{
    const pubnub_send_file_result_t raw = pubnub_send_file_result(future);
    return SendFileResult(
        copy_view(raw.id), copy_view(raw.name), copy_view(raw.timetoken));
}

/** Extractor for @c Future<ListFilesResult>: copies every entry before release. */
inline ListFilesResult extract_list_files_result(pubnub_future_t future)
{
    const pubnub_list_files_result_t raw = pubnub_list_files_result(future);
    std::vector<FileInfo>            files;
    files.reserve(raw.count);
    for (std::size_t i = 0; i < raw.count; ++i) {
        const pubnub_file_info_t c = pubnub_list_files_result_file_at(future, i);
        FileInfo info;
        info.id      = copy_view(c.id);
        info.name    = copy_view(c.name);
        info.size    = c.size;
        info.created = copy_view(c.created);
        files.push_back(std::move(info));
    }
    return ListFilesResult(std::move(files), copy_view(raw.next));
}

/** Extractor for @c Future<DeleteFileResult>: there is nothing to copy. */
inline DeleteFileResult extract_delete_file_result(pubnub_future_t)
{
    return DeleteFileResult();
}

/** Extractor for @c Future<DownloadFileResult>: copies the bytes before release. */
inline DownloadFileResult extract_download_file_result(pubnub_future_t future)
{
    const pubnub_download_file_result_t raw = pubnub_download_file_result(future);
    std::vector<std::uint8_t> data;
    if (raw.data != nullptr && raw.data_len != 0) {
        data.assign(raw.data, raw.data + raw.data_len);
    }
    return DownloadFileResult(std::move(data), raw.decrypted != 0);
}

/** Extractor for @c Future<PublishFileMessageResult>: copies the timetoken before release. */
inline PublishFileMessageResult extract_publish_file_message_result(pubnub_future_t future)
{
    return PublishFileMessageResult(
        copy_view(pubnub_publish_file_message_result(future).timetoken));
}

/** The C layer's id check shared by delete, download, publish and URL: all three non-empty. */
inline bool valid_file_target(StringView channel,
                              StringView file_id,
                              StringView file_name) noexcept
{
    return has_c_text(channel) && has_c_text(file_id) && has_c_text(file_name);
}

} // namespace detail

/**
 * @brief Issues @c pubnub_send_file; see @c Future for completion, release and
 * threading.
 *
 * A failure known before sending comes back as a future that is already
 * complete and takes no request slot: @c PUBNUB_ERR_NOT_INITIALIZED for a
 * moved-from @c Client,
 * @c PUBNUB_ERR_INVALID_ARGUMENT for an empty channel, neither @c file_name nor
 * @c file_path, or a non-zero @c data_size with a null @c data and no @c
 * file_path (the C layer rejects the same, see the checks at the top of @c
 * pubnub_send_file in files_api.c), @c PUBNUB_ERR_OUT_OF_MEMORY when the copy
 * of the bytes cannot be allocated (no exception), and the errors of the C call
 * itself such as a missing publish key or @c PUBNUB_ERR_QUEUE_FULL. The copy is
 * dropped then.
 *
 * The returned future is a composed request. @c await() and @c then() report
 * the end of the whole chain (the upload and the publish included); @c then()
 * runs once, on the SDK thread, after the last step.
 *
 * Destroying the future before it completes cancels the operation, asks again
 * until the cancellation takes (the SDK drops one that meets a response in the
 * same tick) and waits for the SDK thread to finish with the copy. The
 * destructor can block: usually for about one transport round trip, in the
 * worst case (the cancellation misses every step) until the chain ends by
 * itself, bounded by the generate-url and publish timeouts plus @c
 * upload_timeout_ms (5 minutes by default). Inside a wrapper callable (a @c
 * then() callable or a listener) the SDK thread cannot wait for itself: the
 * cancellation is requested and the copy is parked on purpose (kept reachable,
 * never freed: parked copies are never reclaimed, so memory is not bounded
 * under repeated such drops; keep the future and @c await() it there instead of
 * dropping it). Raw @c pubnub_async callbacks and application threads that run
 * the SDK are not detected there; a drop in such a callback can block like @c
 * Future::await(). See @c SendFileResult for the partial-success case.
 */
inline Future<SendFileResult> Client::send_file(const SendFileOptions& options)
{
    using F = Future<SendFileResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_send_file_result);
    }
    if (!detail::has_c_text(options.channel)
        || (options.file_name.is_null() && options.file_path.is_null())
        || (options.data_size != 0 && options.data == nullptr
            && options.file_path.is_null())) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_send_file_result);
    }

    // The holder also marks the request as composed for Future, so it exists without bytes too.
    std::unique_ptr<detail::FileBytes> bytes = detail::FileBytes::create(
        options.data, options.data != nullptr ? options.data_size : 0);
    if (!bytes) {
        return F::failed(PUBNUB_ERR_OUT_OF_MEMORY,
                         &detail::extract_send_file_result);
    }
    pubnub_send_file_opts_t c = pubnub_send_file_opts_t();
    if (options.data != nullptr) {
        c.data = bytes->data();
    }
    c.channel             = detail::c_text(options.channel);
    c.file_name           = detail::c_text(options.file_name);
    c.data_len            = options.data_size;
    c.content_type        = detail::c_text(options.content_type);
    c.message             = detail::c_text(options.message);
    c.meta                = detail::c_text(options.meta);
    c.custom_message_type = detail::c_text(options.custom_message_type);
    c.store               = options.store ? 1 : 0;
    c.ttl                 = options.ttl;
    c.upload_timeout_ms   = options.upload_timeout_ms;
    c.timeout_ms          = options.timeout_ms;
    c.file_path           = detail::c_text(options.file_path);
    return F(pubnub_send_file(ctx_, &c),
             &detail::extract_send_file_result,
             std::unique_ptr<detail::Keepalive>(std::move(bytes)));
}

/**
 * @brief Issues @c pubnub_list_files; see @c Future for completion, release and threading.
 *
 * A moved-from @c Client gives an already complete future with @c PUBNUB_ERR_NOT_INITIALIZED, an
 * empty channel gives @c PUBNUB_ERR_INVALID_ARGUMENT (the C layer rejects the same); neither
 * takes a request slot.
 */
inline Future<ListFilesResult> Client::list_files(const ListFilesOptions& options)
{
    using F = Future<ListFilesResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_list_files_result);
    }
    if (!detail::has_c_text(options.channel)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_list_files_result);
    }
    pubnub_list_files_opts_t c = pubnub_list_files_opts_t();
    c.channel                  = detail::c_text(options.channel);
    c.limit                    = options.limit;
    c.next                     = detail::c_text(options.next);
    c.timeout_ms               = options.timeout_ms;
    return F(pubnub_list_files(ctx_, &c), &detail::extract_list_files_result);
}

/**
 * @brief Issues @c pubnub_delete_file; see @c Future for completion, release and threading.
 *
 * Failures known before sending are the same as for @c list_files, with an empty @c channel,
 * @c file_id or @c file_name as the invalid argument.
 */
inline Future<DeleteFileResult> Client::delete_file(const DeleteFileOptions& options)
{
    using F = Future<DeleteFileResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_delete_file_result);
    }
    if (!detail::valid_file_target(
            options.channel, options.file_id, options.file_name)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_delete_file_result);
    }
    pubnub_delete_file_opts_t c = pubnub_delete_file_opts_t();
    c.channel                   = detail::c_text(options.channel);
    c.file_id                   = detail::c_text(options.file_id);
    c.file_name                 = detail::c_text(options.file_name);
    c.timeout_ms                = options.timeout_ms;
    return F(pubnub_delete_file(ctx_, &c), &detail::extract_delete_file_result);
}

/**
 * @brief Issues @c pubnub_download_file; see @c Future for completion, release and threading.
 *
 * Failures known before sending are the same as for @c delete_file. A reply larger than the
 * build's @c PUBNUB_CFG_FILES_MAX_DOWNLOAD_SIZE completes with @c PUBNUB_ERR_BUFFER_TOO_SMALL.
 */
inline Future<DownloadFileResult> Client::download_file(const DownloadFileOptions& options)
{
    using F = Future<DownloadFileResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_download_file_result);
    }
    if (!detail::valid_file_target(
            options.channel, options.file_id, options.file_name)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_download_file_result);
    }
    pubnub_download_file_opts_t c = pubnub_download_file_opts_t();
    c.channel                     = detail::c_text(options.channel);
    c.file_id                     = detail::c_text(options.file_id);
    c.file_name                   = detail::c_text(options.file_name);
    c.timeout_ms                  = options.timeout_ms;
    return F(pubnub_download_file(ctx_, &c), &detail::extract_download_file_result);
}

/**
 * @brief Issues @c pubnub_publish_file_message; see @c Future for completion,
 * release and threading.
 *
 * Failures known before sending are the same as for @c delete_file; a missing
 * publish key is reported by the C call as @c PUBNUB_ERR_INVALID_ARGUMENT.
 */
inline Future<PublishFileMessageResult>
Client::publish_file_message(const PublishFileMessageOptions& options)
{
    using F = Future<PublishFileMessageResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_publish_file_message_result);
    }
    if (!detail::valid_file_target(
            options.channel, options.file_id, options.file_name)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_publish_file_message_result);
    }
    pubnub_publish_file_message_opts_t c = pubnub_publish_file_message_opts_t();
    c.channel                            = detail::c_text(options.channel);
    c.file_id                            = detail::c_text(options.file_id);
    c.file_name                          = detail::c_text(options.file_name);
    c.message                            = detail::c_text(options.message);
    c.meta                               = detail::c_text(options.meta);
    c.custom_message_type = detail::c_text(options.custom_message_type);
    c.store               = options.store ? 1 : 0;
    c.ttl                 = options.ttl;
    c.timeout_ms          = options.timeout_ms;
    return F(pubnub_publish_file_message(ctx_, &c),
             &detail::extract_publish_file_message_result);
}

/**
 * @brief Builds the download URL of a file (@c pubnub_get_file_url; no network call).
 *
 * The wrapper sizes the buffer: it tries a stack buffer, and when the C layer reports
 * @c PUBNUB_ERR_BUFFER_TOO_SMALL with the required length it retries once with a heap buffer of
 * exactly that size (a changed origin may need one more round, at most three calls). The result
 * is an owning string. Errors: @c PUBNUB_ERR_NOT_INITIALIZED for a moved-from @c Client,
 * @c PUBNUB_ERR_INVALID_ARGUMENT for an empty channel, file id or name, and the errors of the C
 * call. An allocation failure of the result string returns @c PUBNUB_ERR_OUT_OF_MEMORY (it holds
 * no C resource); with @c PN_CPP_THROWS 1 it throws @c std::bad_alloc instead.
 */
inline Result<std::string> Client::get_file_url(const GetFileUrlOptions& options)
{
    if (ctx_ == nullptr) {
        return empty_error();
    }
    if (!detail::valid_file_target(
            options.channel, options.file_id, options.file_name)) {
        return Error(PUBNUB_ERR_INVALID_ARGUMENT);
    }
    pubnub_get_file_url_opts_t c = pubnub_get_file_url_opts_t();
    c.channel                    = detail::c_text(options.channel);
    c.file_id                    = detail::c_text(options.file_id);
    c.file_name                  = detail::c_text(options.file_name);

    char        stack[512];
    std::size_t length = 0;
    pubnub_res_t rc = pubnub_get_file_url(ctx_, &c, stack, sizeof(stack), &length);
    return detail::guard_alloc<Result<std::string>>([&]() -> Result<std::string> {
        if (rc == PUBNUB_OK) {
            return Result<std::string>(std::string(stack, length));
        }
        for (int attempt = 0; rc == PUBNUB_ERR_BUFFER_TOO_SMALL && attempt < 2;
             ++attempt) {
            std::string url(length + 1, '\0');
            rc = pubnub_get_file_url(ctx_, &c, &url[0], url.size(), &length);
            if (rc == PUBNUB_OK) {
                url.resize(length);
                return Result<std::string>(std::move(url));
            }
        }
        return Error(rc);
    });
}

} // namespace pubnub

#endif /* PUBNUB_ENABLE_FILES */

#endif /* PUBNUB_CPP_FEATURES_FILES_HPP */
