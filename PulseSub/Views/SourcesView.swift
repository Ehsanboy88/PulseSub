import SwiftUI
import UIKit

struct SourcesView: View {
    @EnvironmentObject private var store: AppStore
    @State private var showAddSheet = false
    @State private var showPasteSheet = false
    @State private var newName = ""
    @State private var newURL = ""
    @State private var rawPaste = ""

    var body: some View {
        NavigationStack {
            ZStack {
                LiquidGlassBackground()
                ScrollView {
                    VStack(spacing: 14) {
                        actionRow
                        ForEach($store.sources) { $src in
                            sourceRow(source: $src)
                        }
                    }
                    .padding()
                    .padding(.bottom, 26)
                }
            }
            .navigationTitle("Sources")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showAddSheet = true
                    } label: {
                        Image(systemName: "plus.circle.fill")
                            .foregroundStyle(GlassPalette.cyan)
                    }
                }
            }
            .sheet(isPresented: $showAddSheet) {
                addSourceSheet
            }
            .sheet(isPresented: $showPasteSheet) {
                pasteSheet
            }
        }
    }

    private var actionRow: some View {
        HStack(spacing: 10) {
            Button {
                store.fetchOnly()
            } label: {
                HStack(spacing: 6) {
                    if store.isFetching { ProgressView().scaleEffect(0.75) }
                    else { Image(systemName: "arrow.triangle.2.circlepath") }
                    Text(store.isFetching ? "Syncing..." : "Sync All")
                }
                .font(.subheadline.weight(.semibold))
                .frame(maxWidth: .infinity)
                .padding(.vertical, 11)
            }
            .buttonStyle(.borderedProminent)
            .tint(GlassPalette.cyan)
            .foregroundStyle(.black)
            .disabled(store.isFetching)

            Button {
                if let clip = UIPasteboard.general.string, !clip.isEmpty {
                    store.smartImportClipboard(clip, sourceName: "Clipboard")
                } else {
                    showPasteSheet = true
                }
            } label: {
                Label("Paste Sub / Link", systemImage: "doc.on.clipboard")
                    .font(.subheadline.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 11)
            }
            .buttonStyle(.bordered)
            .tint(.white)
        }
    }

    private func sourceRow(source: Binding<SubscriptionSource>) -> some View {
        let src = source.wrappedValue
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(src.name)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.white)
                        ChipView(text: src.category, color: src.isBuiltIn ? GlassPalette.cyan : GlassPalette.violet)
                    }
                    Text(src.url)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.45))
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                Toggle("", isOn: Binding(
                    get: { source.wrappedValue.isEnabled },
                    set: { newVal in
                        source.wrappedValue.isEnabled = newVal
                        store.saveSources()
                    }
                ))
                .labelsHidden()
                .tint(GlassPalette.emerald)
            }

            HStack(spacing: 12) {
                Text(src.lastStatus)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(src.lastStatus.hasPrefix("OK") ? GlassPalette.emerald : (src.lastStatus == "Unreachable" || src.lastStatus == "HTTP error" ? GlassPalette.rose : .secondary))
                if let ms = src.lastLatencyMs {
                    Text("\(ms) ms")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    store.fetchAndScanSingleSource(src)
                } label: {
                    Label("Test Only", systemImage: "bolt.fill")
                        .font(.caption2.weight(.bold))
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(GlassPalette.cyan.opacity(0.18), in: Capsule())
                        .foregroundStyle(GlassPalette.cyan)
                }
                .buttonStyle(.plain)
                .disabled(store.isScanning || store.isFetching)

                if !src.isBuiltIn {
                    Button(role: .destructive) {
                        store.removeSource(src.id)
                    } label: {
                        Image(systemName: "trash")
                            .font(.caption)
                            .foregroundStyle(GlassPalette.rose)
                    }
                }
            }
        }
        .padding(14)
        .liquidGlass(cornerRadius: 18, strokeOpacity: src.isEnabled ? 0.24 : 0.12)
    }

    private var addSourceSheet: some View {
        NavigationStack {
            ZStack {
                LiquidGlassBackground()
                VStack(spacing: 14) {
                    TextField("Source Name (optional)", text: $newName)
                        .padding(12)
                        .background(Color.black.opacity(0.3), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    TextField("https://raw.githubusercontent.com/...", text: $newURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .padding(12)
                        .background(Color.black.opacity(0.3), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    Button {
                        if let src = store.addCustomSource(name: newName, url: newURL) {
                            store.fetchAndScanSingleSource(src)
                        }
                        newName = ""
                        newURL = ""
                        showAddSheet = false
                    } label: {
                        Text("Add & Scan Now")
                            .font(.subheadline.weight(.bold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 13)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(GlassPalette.emerald)
                    .foregroundStyle(.black)

                    Button {
                        store.addCustomSource(name: newName, url: newURL)
                        newName = ""
                        newURL = ""
                        showAddSheet = false
                    } label: {
                        Text("Add Only (Save to List)")
                            .font(.caption.weight(.semibold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                    }
                    .buttonStyle(.bordered)
                    .tint(GlassPalette.cyan)
                    Spacer()
                }
                .padding()
            }
            .navigationTitle("Add Source")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Cancel") { showAddSheet = false }
                }
            }
        }
        .preferredColorScheme(.dark)
    }

    private var pasteSheet: some View {
        NavigationStack {
            ZStack {
                LiquidGlassBackground()
                VStack(spacing: 12) {
                    Text("Paste a subscription URL (https://...), plain URIs (vless://, vmess://, ss://, trojan://), or Base64 text:")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    TextEditor(text: $rawPaste)
                        .scrollContentBackground(.hidden)
                        .font(.system(size: 12, design: .monospaced))
                        .padding(10)
                        .background(Color.black.opacity(0.35), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                        .frame(minHeight: 220)
                    Button {
                        store.smartImportClipboard(rawPaste, sourceName: "Manual Paste")
                        rawPaste = ""
                        showPasteSheet = false
                    } label: {
                        Text("Import & Scan Now")
                            .font(.subheadline.weight(.bold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 13)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(GlassPalette.emerald)
                    .foregroundStyle(.black)
                    Spacer()
                }
                .padding()
            }
            .navigationTitle("Paste Configs")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { showPasteSheet = false }
                }
            }
        }
        .preferredColorScheme(.dark)
    }
}
