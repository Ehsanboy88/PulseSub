import SwiftUI
import UIKit
import CoreImage.CIFilterBuiltins

struct QRCodeSheet: View {
    let title: String
    let subtitle: String
    let payload: String
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ZStack {
                LiquidGlassBackground()
                VStack(spacing: 22) {
                    VStack(spacing: 6) {
                        Text(title)
                            .font(.title3.weight(.bold))
                            .multilineTextAlignment(.center)
                        Text(subtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .padding(.top, 8)

                    if let uiImage = generateQRCode(from: payload) {
                        Image(uiImage: uiImage)
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 248, height: 248)
                            .padding(18)
                            .background(Color.white, in: RoundedRectangle(cornerRadius: 24, style: .continuous))
                            .shadow(color: GlassPalette.cyan.opacity(0.28), radius: 28, y: 10)
                    } else {
                        RoundedRectangle(cornerRadius: 24, style: .continuous)
                            .fill(.ultraThinMaterial)
                            .frame(width: 248, height: 248)
                            .overlay {
                                VStack(spacing: 8) {
                                    Image(systemName: "qrcode")
                                        .font(.largeTitle)
                                    Text("Payload too large for QR.\nUse Copy or Share instead.")
                                        .font(.caption)
                                        .multilineTextAlignment(.center)
                                }
                                .foregroundStyle(.secondary)
                                .padding()
                            }
                    }

                    Text("\(payload.count) characters")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)

                    HStack(spacing: 12) {
                        Button {
                            UIPasteboard.general.string = payload
                        } label: {
                            Label("Copy", systemImage: "doc.on.doc")
                                .font(.subheadline.weight(.semibold))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 13)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(GlassPalette.cyan)
                        .foregroundStyle(.black)

                        ShareLink(item: payload) {
                            Label("Share", systemImage: "square.and.arrow.up")
                                .font(.subheadline.weight(.semibold))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 13)
                        }
                        .buttonStyle(.bordered)
                        .tint(.white)
                    }
                    .padding(.horizontal)

                    Spacer()
                }
                .padding()
            }
            .navigationTitle("QR Code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .preferredColorScheme(.dark)
    }

    private func generateQRCode(from string: String) -> UIImage? {
        guard string.utf8.count < 2900 else { return nil }
        let context = CIContext()
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(string.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        guard let cg = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }
    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}
