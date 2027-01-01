import SwiftUI

struct MainTabView: View {
    @EnvironmentObject private var store: AppStore
    @State private var selectedTab = 0

    var body: some View {
        ZStack(alignment: .bottom) {
            TabView(selection: $selectedTab) {
                TopTenView()
                    .tabItem {
                        Label("Top Picks", systemImage: "bolt.shield.fill")
                    }
                    .tag(0)

                AllNodesView()
                    .tabItem {
                        Label("Nodes", systemImage: "globe.europe.africa.fill")
                    }
                    .tag(1)

                SpoofLabView()
                    .tabItem {
                        Label("SNI Lab", systemImage: "theatermasks.fill")
                    }
                    .tag(2)

                SourcesView()
                    .tabItem {
                        Label("Sources", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .tag(3)

                ToolboxView()
                    .tabItem {
                        Label("Toolbox", systemImage: "wrench.and.screwdriver.fill")
                    }
                    .tag(4)
            }
            .tint(GlassPalette.cyan)

            if let toast = store.toastMessage {
                Text(toast)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .liquidCapsule(tint: GlassPalette.cyan, strokeOpacity: 0.45)
                    .shadow(color: .black.opacity(0.45), radius: 16, y: 6)
                    .padding(.bottom, 64)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.spring(response: 0.32, dampingFraction: 0.8), value: store.toastMessage)
    }
}
