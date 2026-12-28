import SwiftUI

struct ProfileDiagnosticsView: View {
    @State private var info: ProfileDiagnosticsInfo?
    @State private var checkedAt: String = ""

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Signed Profile", icon: "checkmark.shield")) {
                if let info = info {
                    LabeledContent("Status", value: info.profileReady ? "Ready" : "Not ready")
                    LabeledContent("Machine", value: info.machine)
                    LabeledContent("Build", value: info.build)
                    LabeledContent("Kernel UUID", value: info.kernelUUID)
                    LabeledContent("Completeness", value: info.completeness)
                    LabeledContent("VA bits", value: info.vaBits > 0 ? "\(info.vaBits)" : "-")
                    LabeledContent("Generated", value: info.profileGeneratedAt)
                } else {
                    Text("Loading...")
                }
            }

            Section(header: HeaderLabel(text: "Signature", icon: "lock.shield")) {
                if let info = info {
                    LabeledContent("Ed25519", value: info.signatureVerified ? "Verified" : "Failed")
                    LabeledContent("Verify message", value: info.verifyMessage)
                    LabeledContent("Key fingerprint", value: info.keyFingerprint)
                }
            }

            Section(header: HeaderLabel(text: "Profile SHA-256", icon: "number")) {
                if let info = info {
                    Text(info.profileSHA256)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                }
            }

            Section(header: HeaderLabel(text: "Cache", icon: "folder")) {
                if let info = info {
                    Text(info.cachedPath)
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                }
                Button("Reload diagnostics") { reload() }
                if !checkedAt.isEmpty {
                    Text(checkedAt).font(.footnote).foregroundColor(.secondary)
                }
            }
        }
        .navigationTitle("Profile Diagnostics")
        .onAppear { reload() }
    }

    private func reload() {
        info = RemoteProfileUpdater.shared.diagnostics()
        checkedAt = "Checked at \(ISO8601DateFormatter().string(from: Date()))"
    }
}
