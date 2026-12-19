#pragma once

// UPnP (Internet Gateway Device): most home routers forward a port when asked by it. Found by a
// multicast question (SSDP), described by an XML document it serves over HTTP, and asked by SOAP
// calls to the address given there.

#include "librats/nat/port_mapper.h"
#include "librats/util/rats_export.h"

#include <degitx/core/random.hpp>
#include <degitx/url/url.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace degitx::async {
class TaskScope;
} // namespace degitx::async

namespace degitx::http {
struct ClientRequest;
} // namespace degitx::http

namespace librats {

// What is read out of a device's answers, which are whatever a device on the local network cares
// to send. Apart from UpnpMapper so that it can be tested without one.
namespace upnp {

// Where devices listen for the question.
inline constexpr Address kSearchAddress{.ip = IpAddress::v4(239, 255, 255, 250), .port = 1900};

// The text of the first <tag> in `xml`, trimmed; empty when there is none. Tags are compared
// ignoring case, and without a namespace prefix.
[[nodiscard]] RATS_API std::string_view xml_text(std::string_view xml, std::string_view tag);

// Where the description of the device that sent `answer` to a search is: its LOCATION, if that
// is an http URL with the numeric address of a host that is not on the Internet. Others are not
// asked: the answer can come from anyone on the network, and would have us fetch any URL.
[[nodiscard]] RATS_API std::optional<degitx::url::Url> description_url(std::string_view answer);

// The service of a router that forwards ports.
struct WanService {
    std::string type; // "urn:schemas-upnp-org:service:WANIPConnection:1"
    degitx::url::Url control;
};

// The first one in the `description` that came from `from`; Errc::not_found for the other devices
// there are, and Errc::permission_denied for one controlled from the Internet.
[[nodiscard]] RATS_API Result<WanService> find_wan_service(std::string_view description,
                                                           const degitx::url::Url& from);

} // namespace upnp

class RATS_API UpnpMapper final : public PortMapper {
public:
    // `search`: where to ask for routers; the multicast address asks every network this host is on.
    explicit UpnpMapper(const Address& search = upnp::kSearchAddress);

    [[nodiscard]] PortMapTransport transport() const noexcept override {
        return PortMapTransport::UPnP;
    }
    [[nodiscard]] degitx::async::Task<Status> find_router(degitx::async::ThreadPool& pool) override;
    [[nodiscard]] degitx::async::Task<Result<IpAddress>> external_ip() override;
    [[nodiscard]] degitx::async::Task<Result<std::chrono::seconds>>
    open(PortMapping& mapping, std::chrono::seconds lease) override;
    [[nodiscard]] degitx::async::Task<Status> close(PortMapping mapping) override;

private:
    struct Router {
        upnp::WanService service;
        IpAddress us; // this host, as the router knows it
        // It answers any other lease with an error.
        bool permanent_only = false;
    };
    // Looks whether the device described at `location` is a router; the first one found ends
    // `search`.
    degitx::async::Task<void> look_at(degitx::url::Url location, IpAddress us,
                                      degitx::async::TaskScope& search,
                                      std::optional<Router>& found);

    struct Page {
        int status = 0;
        std::string body;
    };
    degitx::async::Task<Result<Page>> fetch(degitx::http::ClientRequest request);

    struct Answer {
        std::string body;
        int fault = 0; // the UPnP error the router answered with, or -(HTTP status); 0: done
    };
    degitx::async::Task<Result<Answer>> call(std::string action, std::string arguments);
    degitx::async::Task<Result<bool>> is_ours(PortMapping mapping);

    Address search_;
    degitx::async::ThreadPool* pool_ = nullptr; // from find_router()
    Router router_;                             // the same
    degitx::Xoshiro256PlusPlus random_;
};

} // namespace librats
