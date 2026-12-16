package app.piry

import uniffi.piry_ffi.ItemSchema
import uniffi.piry_ffi.KindSpec
import uniffi.piry_ffi.itemSchema

/** Item types, their fields and the shared defaults, read from the core once (docs/decisions.md D35). */
val SCHEMA: ItemSchema by lazy { itemSchema() }

fun kindOf(kind: String): KindSpec? = SCHEMA.kinds.find { it.kind == kind }
