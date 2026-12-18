import Foundation
import Darwin

@main struct SessionTest {
    static func main() async {
        alarm(5)
        var fds:[Int32] = [-1,-1]
        precondition(socketpair(AF_UNIX,SOCK_STREAM,0,&fds)==0)
        let input = FileHandle(fileDescriptor:fds[0],closeOnDealloc:true)
        let output = FileHandle(fileDescriptor:fds[1],closeOnDealloc:true)
        var reader = sessionRecords(input).makeAsyncIterator()
        output.write(Data("handover\ncheck".utf8))
        let start = await reader.next()
        precondition(start == Data("handover".utf8))
        output.write(Data("ing\nconnected\n".utf8))
        let next = await reader.next()
        let last = await reader.next()
        precondition(next == Data("checking".utf8) && last == Data("connected".utf8))
        shutdown(fds[1],SHUT_WR)
        let end = await reader.next()
        precondition(end == nil)
        print("Статусы получены до закрытия канала, фрагменты собраны по строкам")
    }
}
