package dev.adshield

// Each handle belongs to a single VPN generation. Close only after its reader and writer finish.
object Relay {
    init {
        System.loadLibrary("relay")
    }

    external fun begin(): Long

    external fun stop(id: Long)

    external fun end(id: Long)

    external fun send(id: Long, frame: ByteArray, length: Int = frame.size)

    external fun receive(id: Long, frame: ByteArray): Int
}
