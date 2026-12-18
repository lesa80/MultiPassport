import Foundation

@main struct PanelLauncherTest {
    static func main() async throws {
        let result = await PanelLauncher.start(client: URL(fileURLWithPath:CommandLine.arguments[1]))
        guard let url = result.url, let ticket = url.fragment?.dropFirst(6),
              let base = URL(string:"http://127.0.0.1:\(url.port!)") else {
            throw NSError(domain:"MultiPassport",code:1,userInfo:[NSLocalizedDescriptionKey:result.message])
        }
        var login = URLRequest(url:base.appendingPathComponent("api/login"))
        login.httpMethod = "POST"
        login.setValue(base.absoluteString,forHTTPHeaderField:"Origin")
        login.setValue("Bearer " + ticket,forHTTPHeaderField:"Authorization")
        let (session,reply) = try await URLSession.shared.data(for:login)
        guard (reply as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.userAuthenticationRequired) }
        var request = URLRequest(url:base.appendingPathComponent("api/state"))
        request.setValue("Bearer " + String(decoding:session,as:UTF8.self), forHTTPHeaderField:"Authorization")
        let (data,response) = try await URLSession.shared.data(for:request)
        guard (response as? HTTPURLResponse)?.statusCode == 200,
              let state = try JSONSerialization.jsonObject(with:data) as? [String:Any],
              let access = state["access"] as? [String:String], let role = access["role"] else { throw URLError(.badServerResponse) }
        print("Панель · HTTP 200 ·",role)
    }
}
