//! Generate a Zeek `__load__.zeek` script from `#[bif("...")]` annotations in Rust source files.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    fs,
    path::Path,
};

use anyhow::Result;
use cargo_metadata::MetadataCommand;
use syn::{FnArg, ItemEnum, ItemFn, ItemStruct, Pat, ReturnType, Type, visit::Visit};

/// Generate a `__load__.zeek` script from Rust declarations.
///
/// # Errors
///
/// Returns an error if the package cannot be found.
pub fn gen_load(out_path: &Path) -> Result<()> {
    let package = crate::default_plugin()?;
    let metadata = MetadataCommand::new().no_deps().exec()?;
    let pkg = metadata
        .workspace_packages()
        .into_iter()
        .find(|p| *p.name == *package)
        .ok_or_else(|| anyhow::anyhow!("unknown package '{package}'"))?;
    let pkg_dir = pkg
        .manifest_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("no parent for manifest"))?;
    let src_dir = pkg_dir.join("src");

    let macro_crates: BTreeSet<String> = pkg
        .dependencies
        .iter()
        .filter(|d| matches!(d.name.as_str(), "zeek-plugin" | "zeek-macros"))
        .map(|d| d.rename.as_ref().unwrap_or(&d.name).replace('-', "_"))
        .collect();

    gen_load_from(src_dir.as_std_path(), out_path, &macro_crates)
}

fn gen_load_from(src_dir: &Path, out_path: &Path, macro_crates: &BTreeSet<String>) -> Result<()> {
    let paths: BTreeSet<_> = fs::read_dir(src_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .collect();

    let files: Vec<_> = paths
        .iter()
        .map(|p| -> Result<_> { Ok(syn::parse_file(&fs::read_to_string(p)?)?) })
        .collect::<Result<_>>()?;

    let mut per_file_types: Vec<BTreeMap<String, String>> = Vec::new();
    for file in &files {
        let mut visitor = BifVisitor::new(macro_crates.clone());
        visitor.visit_file(file);
        per_file_types.push(visitor.zeek_types);
    }

    let mut bifs = Vec::new();
    let mut records = Vec::new();
    let mut enums = Vec::new();
    for (i, file) in files.iter().enumerate() {
        let mut zeek_types = BTreeMap::new();
        for (j, ft) in per_file_types.iter().enumerate() {
            if j != i {
                zeek_types.extend(ft.clone());
            }
        }
        zeek_types.extend(per_file_types[i].clone());

        let mut visitor = BifVisitor {
            zeek_types,
            ..BifVisitor::new(macro_crates.clone())
        };
        visitor.visit_file(file);
        bifs.extend(visitor.bifs);
        records.extend(visitor.records);
        enums.extend(visitor.enums);
    }

    let mut bifs_by_module: BTreeMap<&str, Vec<&BifDecl>> = BTreeMap::new();
    for bif in &bifs {
        let module = bif.zeek_name.rsplit_once("::").map_or("GLOBAL", |(m, _)| m);
        bifs_by_module.entry(module).or_default().push(bif);
    }

    let mut records_by_module: BTreeMap<&str, Vec<&RecordDecl>> = BTreeMap::new();
    for rec in &records {
        let module = rec.zeek_name.rsplit_once("::").map_or("GLOBAL", |(m, _)| m);
        records_by_module.entry(module).or_default().push(rec);
    }

    let mut enums_by_module: BTreeMap<&str, Vec<&EnumDecl>> = BTreeMap::new();
    for en in &enums {
        let module = en.zeek_name.rsplit_once("::").map_or("GLOBAL", |(m, _)| m);
        enums_by_module.entry(module).or_default().push(en);
    }

    let all_modules: BTreeSet<&str> = bifs_by_module
        .keys()
        .chain(records_by_module.keys())
        .chain(enums_by_module.keys())
        .copied()
        .collect();

    let mut output = String::new();
    for module in &all_modules {
        writeln!(output, "module {module};\n")?;
        writeln!(output, "export {{")?;

        // Emit in dependency order: enums before records before functions,
        // so that each section can reference types from earlier sections.
        if let Some(en_decls) = enums_by_module.get(module) {
            for en in en_decls {
                write_enum_decl(&mut output, en)?;
            }
        }

        if let Some(recs) = records_by_module.get(module) {
            for rec in recs {
                write_record_decl(&mut output, rec)?;
            }
        }

        if let Some(decls) = bifs_by_module.get(module) {
            for decl in decls {
                write_bif_decl(&mut output, decl)?;
            }
        }

        writeln!(output, "}}")?;
    }

    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, output)?;
    Ok(())
}

fn ensure_blank_line(output: &mut String) {
    if !output.ends_with("\n\n") {
        output.push('\n');
    }
}

fn write_doc_lines(output: &mut String, lines: &[String], indent: &str) -> std::fmt::Result {
    for line in lines {
        let trimmed = line.strip_prefix(' ').unwrap_or(line);
        writeln!(output, "{indent}## {trimmed}")?;
    }
    Ok(())
}

fn write_enum_decl(output: &mut String, en: &EnumDecl) -> std::fmt::Result {
    let type_name = en
        .zeek_name
        .rsplit_once("::")
        .map_or(en.zeek_name.as_str(), |(_, n)| n);
    ensure_blank_line(output);
    write_doc_lines(output, &en.doc, "\t")?;
    writeln!(output, "\ttype {type_name}: enum {{")?;
    for v in &en.variants {
        write_doc_lines(output, &v.doc, "\t\t")?;
        writeln!(output, "\t\t{type_name}_{name},", name = v.name)?;
    }
    writeln!(output, "\t}};")?;
    Ok(())
}

fn write_record_decl(output: &mut String, rec: &RecordDecl) -> std::fmt::Result {
    let type_name = rec
        .zeek_name
        .rsplit_once("::")
        .map_or(rec.zeek_name.as_str(), |(_, n)| n);
    ensure_blank_line(output);
    write_doc_lines(output, &rec.doc, "\t")?;
    writeln!(output, "\ttype {type_name}: record {{")?;
    for field in &rec.fields {
        let optional = if field.optional { " &optional" } else { "" };
        write_doc_lines(output, &field.doc, "\t\t")?;
        writeln!(
            output,
            "\t\t{name}: {ty}{optional};",
            name = field.name,
            ty = field.zeek_type,
        )?;
    }
    writeln!(output, "\t}};")?;
    Ok(())
}

fn write_bif_decl(output: &mut String, decl: &BifDecl) -> std::fmt::Result {
    let has_doc = !decl.doc.is_empty();
    if has_doc {
        ensure_blank_line(output);
        write_doc_lines(output, &decl.doc, "\t")?;
    }
    let func_name = decl
        .zeek_name
        .rsplit_once("::")
        .map_or(decl.zeek_name.as_str(), |(_, f)| f);
    let params: Vec<String> = decl
        .params
        .iter()
        .map(|(name, ty)| format!("{name}: {ty}"))
        .collect();
    writeln!(
        output,
        "\tglobal {func_name}: function({params}): {ret};",
        params = params.join(", "),
        ret = decl.ret_type,
    )?;
    if has_doc {
        writeln!(output)?;
    }
    Ok(())
}

struct BifDecl {
    zeek_name: String,
    doc: Vec<String>,
    params: Vec<(String, String)>,
    ret_type: String,
}

struct RecordFieldDecl {
    name: String,
    doc: Vec<String>,
    zeek_type: String,
    optional: bool,
}

struct RecordDecl {
    zeek_name: String,
    doc: Vec<String>,
    fields: Vec<RecordFieldDecl>,
}

struct EnumVariantDecl {
    name: String,
    doc: Vec<String>,
}

struct EnumDecl {
    zeek_name: String,
    doc: Vec<String>,
    variants: Vec<EnumVariantDecl>,
}

struct BifVisitor {
    macro_crates: BTreeSet<String>,
    aliases: BTreeMap<String, Type>,
    /// Maps Rust type name to fully qualified Zeek type name (for enums and records).
    zeek_types: BTreeMap<String, String>,
    bifs: Vec<BifDecl>,
    records: Vec<RecordDecl>,
    enums: Vec<EnumDecl>,
}

impl BifVisitor {
    fn new(macro_crates: BTreeSet<String>) -> Self {
        Self {
            macro_crates,
            aliases: BTreeMap::new(),
            zeek_types: BTreeMap::new(),
            bifs: Vec::new(),
            records: Vec::new(),
            enums: Vec::new(),
        }
    }
}

impl<'ast> Visit<'ast> for BifVisitor {
    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        self.aliases
            .insert(item.ident.to_string(), (*item.ty).clone());
        syn::visit::visit_item_type(self, item);
    }

    fn visit_item_struct(&mut self, strukt: &'ast ItemStruct) {
        if let Some(zeek_name) = extract_zeek_attr(&strukt.attrs, "record_view", &self.macro_crates)
        {
            self.zeek_types.insert(strukt.ident.to_string(), zeek_name);
            return;
        }

        let Some(zeek_name) = extract_zeek_attr(&strukt.attrs, "record", &self.macro_crates) else {
            return;
        };

        self.zeek_types
            .insert(strukt.ident.to_string(), zeek_name.clone());

        let syn::Fields::Named(named) = &strukt.fields else {
            return;
        };

        let fields = named
            .named
            .iter()
            .filter_map(|f| {
                let name = f.ident.as_ref()?.to_string();
                let doc = extract_field_doc_lines(f);
                let (inner_ty, optional) = if let Some(inner) = extract_option_inner(&f.ty) {
                    (inner, true)
                } else {
                    (&f.ty, false)
                };
                let zeek_type = rust_return_type_to_zeek(inner_ty, &self.aliases, &self.zeek_types);
                Some(RecordFieldDecl {
                    name,
                    doc,
                    zeek_type,
                    optional,
                })
            })
            .collect();

        let doc = extract_struct_doc_lines(strukt);

        self.records.push(RecordDecl {
            zeek_name,
            doc,
            fields,
        });
    }

    fn visit_item_enum(&mut self, en: &'ast ItemEnum) {
        let Some(zeek_name) = extract_zeek_attr(&en.attrs, "enum_", &self.macro_crates) else {
            return;
        };

        let variants = en
            .variants
            .iter()
            .map(|v| EnumVariantDecl {
                name: v.ident.to_string(),
                doc: extract_attr_doc_lines(&v.attrs),
            })
            .collect();

        let doc = extract_attr_doc_lines(&en.attrs);

        self.zeek_types
            .insert(en.ident.to_string(), zeek_name.clone());
        self.enums.push(EnumDecl {
            zeek_name,
            doc,
            variants,
        });
    }

    fn visit_item_fn(&mut self, func: &'ast ItemFn) {
        let Some(zeek_name) = extract_zeek_attr(&func.attrs, "bif", &self.macro_crates) else {
            return;
        };

        let params: Vec<(String, String)> = func
            .sig
            .inputs
            .iter()
            .filter_map(|arg| {
                let FnArg::Typed(pat_ty) = arg else {
                    return None;
                };
                let name = match pat_ty.pat.as_ref() {
                    Pat::Ident(p) => p.ident.to_string(),
                    _ => return None,
                };
                let zeek_ty = rust_type_to_zeek(&pat_ty.ty, &self.aliases, &self.zeek_types);
                Some((name, zeek_ty))
            })
            .collect();

        let ret_type = match &func.sig.output {
            ReturnType::Default => "bool".to_string(),
            ReturnType::Type(_, ty) => {
                rust_return_type_to_zeek(ty, &self.aliases, &self.zeek_types)
            }
        };

        let doc = extract_doc_lines(func);

        self.bifs.push(BifDecl {
            zeek_name,
            doc,
            params,
            ret_type,
        });
    }
}

fn extract_doc_lines(func: &ItemFn) -> Vec<String> {
    extract_attr_doc_lines(&func.attrs)
}

fn is_zeek_macro_attr(attr: &syn::Attribute, name: &str, macro_crates: &BTreeSet<String>) -> bool {
    let segs: Vec<_> = attr
        .path()
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    match segs.as_slice() {
        [n] if n == name => true,
        [prefix, n] if n == name => macro_crates.contains(prefix),
        _ => false,
    }
}

fn extract_zeek_attr(
    attrs: &[syn::Attribute],
    name: &str,
    macro_crates: &BTreeSet<String>,
) -> Option<String> {
    for attr in attrs {
        if !is_zeek_macro_attr(attr, name, macro_crates) {
            continue;
        }
        if let syn::Meta::List(list) = &attr.meta {
            let lit: syn::LitStr = syn::parse2(list.tokens.clone()).ok()?;
            return Some(lit.value());
        }
    }
    None
}

fn extract_attr_doc_lines(attrs: &[syn::Attribute]) -> Vec<String> {
    attrs
        .iter()
        .filter_map(|attr| {
            if !attr.path().is_ident("doc") {
                return None;
            }
            if let syn::Meta::NameValue(nv) = &attr.meta
                && let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) = &nv.value
            {
                return Some(s.value());
            }
            None
        })
        .collect()
}

fn extract_struct_doc_lines(strukt: &ItemStruct) -> Vec<String> {
    extract_attr_doc_lines(&strukt.attrs)
}

fn extract_field_doc_lines(field: &syn::Field) -> Vec<String> {
    extract_attr_doc_lines(&field.attrs)
}

fn base_type_name(ty: &Type) -> String {
    let s = quote_type(ty);
    let without_generics = s.split('<').next().unwrap_or(&s);
    without_generics
        .rsplit("::")
        .next()
        .unwrap_or(without_generics)
        .to_string()
}

fn quote_type(ty: &Type) -> String {
    use quote::ToTokens;
    ty.to_token_stream().to_string().replace(' ', "")
}

// Resolve `type Foo = Bar<Baz>` aliases collected from the same file.
fn resolve_type<'a>(ty: &'a Type, aliases: &'a BTreeMap<String, Type>) -> &'a Type {
    if let Type::Path(p) = ty
        && p.path.segments.len() == 1
        && p.path.segments[0].arguments.is_none()
        && let Some(resolved) = aliases.get(&p.path.segments[0].ident.to_string())
    {
        return resolved;
    }
    ty
}

// Map Rust parameter types to Zeek: u8/u32/u64 -> count, i64 -> int, f64 -> double,
// Val -> any, Opaque<T> -> opaque of T.
fn rust_type_to_zeek(
    ty: &Type,
    aliases: &BTreeMap<String, Type>,
    zeek_types: &BTreeMap<String, String>,
) -> String {
    let ty = resolve_type(ty, aliases);
    match ty {
        Type::Reference(r) => rust_type_to_zeek(&r.elem, aliases, zeek_types),
        Type::Path(_) => {
            let name = base_type_name(ty);
            match name.as_str() {
                "u8" | "u16" | "u32" | "u64" => "count".to_string(),
                "i8" | "i16" | "i32" | "i64" => "int".to_string(),
                "f64" => "double".to_string(),
                "bool" => "bool".to_string(),
                "Val" => "any".to_string(),
                "str" | "Cow" | "Bytes" | "String" => "string".to_string(),
                "Port" => "port".to_string(),
                "Addr" => "addr".to_string(),
                "Subnet" => "subnet".to_string(),
                "Duration" => "interval".to_string(),
                "OffsetDateTime" => "time".to_string(),
                "Opaque" => {
                    let inner = extract_opaque_inner(ty, aliases);
                    format!("opaque of {inner}")
                }
                "Vector" => {
                    let inner = extract_option_inner(ty).map_or_else(
                        || "any".to_string(),
                        |t| rust_type_to_zeek(t, aliases, zeek_types),
                    );
                    format!("vector of {inner}")
                }
                "Table" => {
                    let key = extract_generic_arg(ty, 0).map_or_else(
                        || "any".to_string(),
                        |t| table_key_to_zeek(t, aliases, zeek_types),
                    );
                    let val = extract_generic_arg(ty, 1).map_or_else(
                        || "any".to_string(),
                        |t| rust_type_to_zeek(t, aliases, zeek_types),
                    );
                    format!("table[{key}] of {val}")
                }
                "Set" => {
                    let key = extract_option_inner(ty).map_or_else(
                        || "any".to_string(),
                        |t| table_key_to_zeek(t, aliases, zeek_types),
                    );
                    format!("set[{key}]")
                }
                other => zeek_types
                    .get(other)
                    .cloned()
                    .unwrap_or_else(|| other.to_string()),
            }
        }
        _ => "any".to_string(),
    }
}

fn rust_return_type_to_zeek(
    ty: &Type,
    aliases: &BTreeMap<String, Type>,
    zeek_types: &BTreeMap<String, String>,
) -> String {
    let ty = resolve_type(ty, aliases);
    let name = base_type_name(ty);
    match name.as_str() {
        "bool" => "bool".to_string(),
        "f64" => "double".to_string(),
        "i8" | "i16" | "i32" | "i64" => "int".to_string(),
        "u8" | "u16" | "u32" | "u64" => "count".to_string(),
        "Bytes" | "String" => "string".to_string(),
        "Val" => "any".to_string(),
        "Vec" => {
            let inner = extract_option_inner(ty).map_or_else(
                || "any".to_string(),
                |t| rust_return_type_to_zeek(t, aliases, zeek_types),
            );
            format!("vector of {inner}")
        }
        "Table" => {
            let key = extract_generic_arg(ty, 0).map_or_else(
                || "any".to_string(),
                |t| table_key_to_zeek(t, aliases, zeek_types),
            );
            let val = extract_generic_arg(ty, 1).map_or_else(
                || "any".to_string(),
                |t| rust_return_type_to_zeek(t, aliases, zeek_types),
            );
            format!("table[{key}] of {val}")
        }
        "Set" => {
            let key = extract_option_inner(ty).map_or_else(
                || "any".to_string(),
                |t| table_key_to_zeek(t, aliases, zeek_types),
            );
            format!("set[{key}]")
        }
        "Port" => "port".to_string(),
        "Addr" => "addr".to_string(),
        "Subnet" => "subnet".to_string(),
        "Duration" => "interval".to_string(),
        "OffsetDateTime" => "time".to_string(),
        "Opaque" => {
            let inner = extract_opaque_inner(ty, aliases);
            format!("opaque of {inner}")
        }
        "Option" => {
            if let Some(inner) = extract_option_inner(ty) {
                rust_return_type_to_zeek(inner, aliases, zeek_types)
            } else {
                "any".to_string()
            }
        }
        other => zeek_types
            .get(other)
            .cloned()
            .unwrap_or_else(|| other.to_string()),
    }
}

fn extract_opaque_inner(ty: &Type, aliases: &BTreeMap<String, Type>) -> String {
    if let Type::Path(p) = unwrap_reference(ty)
        && let Some(seg) = p.path.segments.last()
        && let syn::PathArguments::AngleBracketed(args) = &seg.arguments
        && let Some(syn::GenericArgument::Type(inner)) = args.args.first()
    {
        let resolved = resolve_type(inner, aliases);
        return base_type_name(resolved);
    }
    "unknown".to_string()
}

fn extract_option_inner(ty: &Type) -> Option<&Type> {
    extract_generic_arg(ty, 0)
}

fn extract_generic_arg(ty: &Type, index: usize) -> Option<&Type> {
    if let Type::Path(p) = ty
        && let Some(seg) = p.path.segments.last()
        && let syn::PathArguments::AngleBracketed(args) = &seg.arguments
        && let Some(syn::GenericArgument::Type(inner)) = args.args.iter().nth(index)
    {
        return Some(inner);
    }
    None
}

fn table_key_to_zeek(
    ty: &Type,
    aliases: &BTreeMap<String, Type>,
    zeek_types: &BTreeMap<String, String>,
) -> String {
    let ty = resolve_type(ty, aliases);
    if let Type::Tuple(tup) = ty {
        tup.elems
            .iter()
            .map(|t| rust_type_to_zeek(t, aliases, zeek_types))
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        rust_type_to_zeek(ty, aliases, zeek_types)
    }
}

fn unwrap_reference(ty: &Type) -> &Type {
    match ty {
        Type::Reference(r) => &r.elem,
        other => other,
    }
}
