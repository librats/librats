import Foundation
import XCTest
@testable import Librats

/// Two nodes in one process, dialing each other over the loopback. Runs on the
/// Mac (`swift test`) and on an iOS simulator (`xcodebuild test`), so it covers
/// what a compile cannot: that Swift closures survive the trip through the C
/// callbacks, and that the reactor, transport and Noise handshake really run.
final class RatsNodeTests: XCTestCase {
    private let timeout: TimeInterval = 15

    /// A listening server and a dial-only client, connected; `setUp` registers
    /// whatever handlers the test needs before either starts.
    private func connectedPair(
        setUp: (_ server: RatsNode, _ client: RatsNode) throws -> Void = { _, _ in }
    ) throws -> (server: RatsNode, client: RatsNode) {
        let server = try RatsNode()
        var clientConfig = RatsNode.Configuration()
        clientConfig.dialOnly = true
        let client = try RatsNode(configuration: clientConfig)

        let connected = expectation(description: "client connected")
        try client.onPeerConnected { _ in connected.fulfill() }
        try setUp(server, client)

        try server.start()
        try client.start()
        XCTAssertNotEqual(server.listenPort, 0)
        try client.connect(host: "127.0.0.1", port: server.listenPort)
        wait(for: [connected], timeout: timeout)
        return (server, client)
    }

    func testHandshakeAndEcho() throws {
        let echoed = expectation(description: "echo")
        let received = Locked<Data?>(nil)

        let (server, client) = try connectedPair { server, client in
            // The server echoes whatever lands on "chat" straight back.
            try server.onMessage(channel: "chat") { [weak server] peer, data in
                try? server?.send(data, to: peer, on: "chat")
            }
            try client.onMessage(channel: "chat") { _, data in
                received.value = data
                echoed.fulfill()
            }
        }

        XCTAssertEqual(client.peers, [server.localID])
        let info = try XCTUnwrap(client.peerInfo(server.localID))
        XCTAssertEqual(info.direction, .outbound)
        XCTAssertNotEqual(info.transport, .relay)

        let message = Data("hello from swift".utf8)
        try client.send(message, to: server.localID, on: "chat")
        wait(for: [echoed], timeout: timeout)
        XCTAssertEqual(received.value, message)
    }

    func testDisconnectReportsReason() throws {
        let gone = expectation(description: "disconnected")
        let reason = Locked<CloseReason?>(nil)
        let (server, client) = try connectedPair { _, client in
            try client.onPeerDisconnected { _, why in
                reason.value = why
                gone.fulfill()
            }
        }
        try client.disconnect(server.localID)
        wait(for: [gone], timeout: timeout)
        XCTAssertEqual(reason.value, .local)
    }

    func testJSON() throws {
        let got = expectation(description: "json")
        let text = Locked<String?>(nil)
        let (server, client) = try connectedPair { server, client in
            try server.enableJSON()
            try client.enableJSON()
            try server.onJSON(type: "greeting") { _, json in
                text.value = json
                got.fulfill()
            }
        }
        try client.sendJSON(#"{"hello":"world"}"#, type: "greeting", to: server.localID)
        wait(for: [got], timeout: timeout)
        let decoded = try JSONDecoder().decode([String: String].self, from: Data(text.value!.utf8))
        XCTAssertEqual(decoded, ["hello": "world"])

        XCTAssertThrowsError(try client.sendJSON("{not json", type: "greeting", to: server.localID)) {
            XCTAssertEqual(($0 as? RatsError)?.code, .invalidArgument)
        }
    }

    func testFileTransfer() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("librats-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: root) }
        for dir in ["send", "recv", "tmp-a", "tmp-b"] {
            try fm.createDirectory(at: root.appendingPathComponent(dir), withIntermediateDirectories: true)
        }
        let source = root.appendingPathComponent("send/blob.bin")
        let destination = root.appendingPathComponent("recv/blob.bin")
        let payload = Data((0..<(512 * 1024)).map { UInt8(truncatingIfNeeded: $0 &* 31) })
        try payload.write(to: source)

        let done = expectation(description: "received")
        let completion = Locked<FileCompletion?>(nil)
        let (server, client) = try connectedPair { server, client in
            try server.enableFileTransfer(temporaryDirectory: root.appendingPathComponent("tmp-a"))
            try client.enableFileTransfer(temporaryDirectory: root.appendingPathComponent("tmp-b"))
            // The server answers the offer from its own handler.
            try server.onFileOffer { [weak server] offer in
                try? server?.acceptFile(offer.transferID, from: offer.peer, to: destination)
            }
            try server.onFileComplete { result in
                completion.value = result
                done.fulfill()
            }
        }

        try client.sendFile(at: source, to: server.localID)
        wait(for: [done], timeout: 30)
        XCTAssertEqual(completion.value?.success, true)
        XCTAssertEqual(try Data(contentsOf: destination), payload)
    }

    func testPubSub() throws {
        // Not registered with the test case: it is polled with XCTWaiter below.
        let got = XCTestExpectation(description: "published")
        got.assertForOverFulfill = false
        let (server, client) = try connectedPair { server, client in
            try server.enablePubSub()
            try client.enablePubSub()
            try server.subscribe("rooms/test") { [serverID = server.localID] peer, topic, data in
                // A subscribed publisher hears itself; only the client's message counts.
                guard peer != serverID else { return }
                XCTAssertEqual(topic, "rooms/test")
                XCTAssertEqual(data, Data("ping".utf8))
                got.fulfill()
            }
            try client.subscribe("rooms/test") { _, _, _ in }
        }
        _ = server
        // Subscriptions are announced asynchronously and the mesh forms on the
        // heartbeat, so the first publishes may reach nobody: repeat until one does.
        let deadline = Date().addingTimeInterval(timeout)
        while XCTWaiter().wait(for: [got], timeout: 0.25) != .completed {
            guard Date() < deadline else { return XCTFail("no pub/sub delivery in \(timeout)s") }
            try client.publish(Data("ping".utf8), to: "rooms/test")
        }
    }

    func testErrors() throws {
        XCTAssertThrowsError(try {
            var config = RatsNode.Configuration()
            config.transports = []
            _ = try RatsNode(configuration: config)
        }()) { XCTAssertEqual(($0 as? RatsError)?.code, .invalidArgument) }

        let node = try RatsNode()
        let stranger = String(repeating: "ab", count: 32)
        XCTAssertThrowsError(try node.publish(Data(), to: "t")) {
            XCTAssertEqual(($0 as? RatsError)?.code, .notEnabled)
        }
        try node.start()
        XCTAssertThrowsError(try node.send(Data([1]), to: stranger, on: "chat")) {
            XCTAssertEqual(($0 as? RatsError)?.code, .noSuchPeer)
        }
        XCTAssertThrowsError(try node.enablePing()) {
            XCTAssertEqual(($0 as? RatsError)?.code, .alreadyStarted)
        }
        XCTAssertThrowsError(try node.onPeerConnected { _ in }) {
            XCTAssertEqual(($0 as? RatsError)?.code, .alreadyStarted)
        }
        XCTAssertNil(node.peerInfo(stranger))
        XCTAssertFalse(node.isWritable(stranger))
        node.stop()
        node.stop()   // idempotent
    }

    func testReleasingInsideAnInlineHandler() throws {
        // With inline delivery a handler runs on a reactor thread; dropping the
        // last reference there must not try to join that thread.
        let released = expectation(description: "released")
        var server: RatsNode? = try RatsNode(callbackQueue: nil)
        let holder = Locked<RatsNode?>(nil)
        try server!.onPeerConnected { _ in
            holder.value = nil   // last reference to the server goes here
            released.fulfill()
        }
        try server!.start()
        let port = server!.listenPort
        holder.value = server
        server = nil

        let client = try RatsNode()
        try client.start()
        try client.connect(host: "127.0.0.1", port: port)
        wait(for: [released], timeout: timeout)
    }

    func testLogHandler() throws {
        let records = Locked<[(LogLevel, String, String)]>([])
        let logged = expectation(description: "a record of the node")
        logged.assertForOverFulfill = false
        RatsLibrary.setLogHandler { level, category, message in
            records.value.append((level, category, message))
            if category == "rats.node" { logged.fulfill() }
        }
        defer { RatsLibrary.setLogHandler(nil) }
        try RatsNode().start()
        wait(for: [logged], timeout: timeout)
        XCTAssertTrue(records.value.allSatisfy { !$0.2.isEmpty })
    }

    func testLibrary() {
        XCTAssertFalse(RatsLibrary.version.isEmpty)
    }
}

/// A value handlers on another thread can write and the test can read.
final class Locked<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var _value: Value
    init(_ value: Value) { _value = value }
    var value: Value {
        get { lock.lock(); defer { lock.unlock() }; return _value }
        set { lock.lock(); _value = newValue; lock.unlock() }
    }
}
