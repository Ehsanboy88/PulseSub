import SwiftUI
import UIKit

struct CleanCFIPCard: View {
    @EnvironmentObject private var store: AppStore

    private var cleanFound: [CleanIPResult] {
        store.cfResults.filter { $0.status == .tlsOK }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Cloudflare Clean IP", systemImage: "network.badge.shield.half.filled")
                    .font(.headline)
                    .foregroundStyle(GlassPalette.cyan)
                Spacer()
                Button {
                    store.scanCleanCFIPs()
                } label: {
                    HStack(spacing: 5) {
                        if store.isScanningCF { ProgressView().scaleEffect(0.7) }
                        Text(store.isScanningCF ? "Scanning" : "Scan CF")
                            .font(.caption.weight(.bold))
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(GlassPalette.cyan, in: Capsule())
                    .foregroundStyle(.black)
                }
                .disabled(store.isScanningCF)
            }

            HStack(spacing: 8) {
                TextField("Test SNI (e.g. speed.cloudflare.com)", text: $store.cfTestSNI)
                    .font(.system(.caption, design: .monospaced))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                    .background(Color.black.opacity(0.26), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }

            if !store.activeCFIP.isEmpty {
                HStack(spacing: 8) {
                    ChipView(text: "ACTIVE", color: GlassPalette.emerald)
                    Text(store.activeCFIP)
                        .font(.system(.caption, design: .monospaced).weight(.bold))
                        .foregroundStyle(GlassPalette.emerald)
                    Spacer()
                    Button("Clear") {
                        store.applyCFIP("")
                    }
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(GlassPalette.rose)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(GlassPalette.emerald.opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }

            if !cleanFound.isEmpty {
                VStack(spacing: 6) {
                    ForEach(cleanFound.prefix(6)) { item in
                        HStack {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(item.ip)
                                    .font(.system(size: 13, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(.white)
                                Text(item.provider)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if let ms = item.tlsMs {
                                Text("\(ms) ms")
                                    .font(.system(size: 13, weight: .bold, design: .rounded))
                                    .foregroundStyle(GlassPalette.latencyColor(ms))
                            }
                            Button {
                                store.applyCFIP(item.ip)
                            } label: {
                                Text(store.activeCFIP == item.ip ? "Applied" : "Apply")
                                    .font(.caption2.weight(.bold))
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .background(
                                        store.activeCFIP == item.ip ? GlassPalette.emerald.opacity(0.28) : GlassPalette.cyan.opacity(0.22),
                                        in: Capsule()
                                    )
                                    .foregroundStyle(store.activeCFIP == item.ip ? GlassPalette.emerald : GlassPalette.cyan)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.vertical, 2)
                    }
                }
            } else {
                Text("Finds clean Cloudflare edge IPs on your current network. Applied automatically to WS/gRPC/HTTPUpgrade configs (REALITY stays untouched).")
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.55))
            }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 22, tint: GlassPalette.cyan, strokeOpacity: 0.22)
    }
}

struct NetworkProfilesCard: View {
    @EnvironmentObject private var store: AppStore

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("Operator / Network Profiles", systemImage: "simcard.2.fill")
                .font(.headline)
                .foregroundStyle(GlassPalette.amber)

            LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 8) {
                ForEach(store.networkProfiles) { profile in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 6) {
                            Image(systemName: profile.icon)
                                .font(.caption.weight(.bold))
                                .foregroundStyle(GlassPalette.amber)
                            Text(profile.label)
                                .font(.caption.weight(.bold))
                                .foregroundStyle(.white)
                            Spacer()
                            if profile.savedAt != nil {
                                Circle().fill(GlassPalette.emerald).frame(width: 6, height: 6)
                            }
                        }

                        if profile.savedAt != nil {
                            Text(profile.cleanCFIP.isEmpty ? "\(profile.savedTopNodes.count) nodes saved" : "CF: \(profile.cleanCFIP)")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        } else {
                            Text("Empty slot")
                                .font(.system(size: 10))
                                .foregroundStyle(.white.opacity(0.4))
                        }

                        HStack(spacing: 6) {
                            Button("Save") {
                                store.saveCurrentToProfile(profile.id)
                            }
                            .font(.caption2.weight(.bold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 5)
                            .background(GlassPalette.amber.opacity(0.22), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                            .foregroundStyle(GlassPalette.amber)
                            .buttonStyle(.plain)

                            Button("Load") {
                                store.loadProfile(profile.id)
                            }
                            .font(.caption2.weight(.bold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 5)
                            .background(Color.white.opacity(0.1), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                            .foregroundStyle(.white)
                            .disabled(profile.savedAt == nil)
                            .opacity(profile.savedAt == nil ? 0.45 : 1)
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(10)
                    .background(Color.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .stroke(Color.white.opacity(0.12), lineWidth: 1)
                    )
                }
            }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 22, tint: GlassPalette.amber, strokeOpacity: 0.2)
    }
}

struct SecretGistCard: View {
    @EnvironmentObject private var store: AppStore
    @State private var tokenInput: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Permanent HTTPS Sub (Secret Gist)", systemImage: "icloud.and.arrow.up.fill")
                    .font(.headline)
                    .foregroundStyle(GlassPalette.violet)
                Spacer()
                ChipView(
                    text: store.hasSavedGistToken ? "KEY SAVED" : "SETUP",
                    color: store.hasSavedGistToken ? GlassPalette.emerald : .gray
                )
            }

            Text("Stores your GitHub token (with only `gist` scope) inside iOS Keychain. Pushes Top Picks to one permanent secret https:// link that auto-updates Hiddify, Happ, laptop & TV even when PulseSub is closed.")
                .font(.caption2)
                .foregroundStyle(.white.opacity(0.6))

            if !store.hasSavedGistToken {
                HStack(spacing: 8) {
                    SecureField("ghp_... (gist scope only)", text: $tokenInput)
                        .font(.system(.caption, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                        .background(Color.black.opacity(0.26), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                    Button("Save") {
                        store.saveGistToken(tokenInput)
                        tokenInput = ""
                    }
                    .font(.caption.weight(.bold))
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(GlassPalette.violet, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                    .foregroundStyle(.white)
                    .disabled(tokenInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            } else {
                HStack(spacing: 8) {
                    Button {
                        store.pushToSecretGist()
                    } label: {
                        HStack(spacing: 6) {
                            if store.isSyncingGist { ProgressView().scaleEffect(0.7) }
                            Image(systemName: "arrow.triangle.2.circlepath")
                            Text(store.isSyncingGist ? "Syncing..." : "Push Top \(store.settings.topCount)")
                                .font(.caption.weight(.bold))
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(GlassPalette.violet, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .foregroundStyle(.white)
                    }
                    .disabled(store.isSyncingGist)
                    .buttonStyle(.plain)

                    Button("Disconnect") {
                        store.clearGistConfig()
                    }
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                    .background(GlassPalette.rose.opacity(0.18), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .foregroundStyle(GlassPalette.rose)
                    .buttonStyle(.plain)
                }
            }

            if let cfg = store.gistConfig {
                VStack(alignment: .leading, spacing: 6) {
                    Text(cfg.subRawURL)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(GlassPalette.emerald)
                        .lineLimit(2)

                    HStack(spacing: 8) {
                        Button {
                            UIPasteboard.general.string = cfg.subRawURL
                            store.showToast("Copied permanent https:// sub")
                        } label: {
                            Label("Copy URL", systemImage: "doc.on.doc")
                                .font(.caption2.weight(.bold))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 7)
                                .background(GlassPalette.emerald.opacity(0.2), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                .foregroundStyle(GlassPalette.emerald)
                        }
                        .buttonStyle(.plain)

                        Button {
                            store.openGistInClient(.hiddify, useJSON: true)
                        } label: {
                            Label("Open in Hiddify", systemImage: "bolt.shield.fill")
                                .font(.caption2.weight(.bold))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 7)
                                .background(GlassPalette.violet.opacity(0.24), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                .foregroundStyle(.white)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(10)
                .background(Color.black.opacity(0.24), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            } else if store.gistStatus != "Not connected" {
                Text(store.gistStatus)
                    .font(.caption2)
                    .foregroundStyle(GlassPalette.amber)
            }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 22, tint: GlassPalette.violet, strokeOpacity: 0.24)
    }
}
