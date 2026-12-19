use proc_macro::TokenStream;
use proc_macro_crate::{FoundCrate, crate_name};
use quote::{format_ident, quote, quote_spanned};
use syn::{
    FnArg, GenericArgument, ItemFn, ItemStruct, Pat, PathArguments, ReturnType, Type,
    parse_macro_input, spanned::Spanned,
};

mod plugin_macro;

pub(crate) fn macros_path() -> proc_macro2::TokenStream {
    match crate_name("zeek-plugin") {
        Ok(FoundCrate::Itself) => return quote!(crate::macros),
        Ok(FoundCrate::Name(n)) => {
            let ident = format_ident!("{}", n);
            return quote!(::#ident::macros);
        }
        Err(_) => {}
    }
    match crate_name("zeek-macros") {
        Ok(FoundCrate::Itself) => quote!(crate),
        Ok(FoundCrate::Name(name)) => {
            let ident = format_ident!("{}", name);
            quote!(::#ident)
        }
        Err(_) => quote!(::zeek_macros),
    }
}

pub(crate) fn ffi_path() -> proc_macro2::TokenStream {
    let macros = macros_path();
    quote!(#macros::ffi)
}

/// Generates a wrapper for a Rust function so it can be registered as a Zeek BIF.
///
/// The attribute accepts an optional Zeek function name. When provided, the
/// companion module also emits a `__BIF_META` const for build-time code
/// generation.
///
/// # Parameter conventions
///
/// Each parameter's extraction and passing strategy is derived from its type:
///
/// | Zeek type      | Signature form      | Extraction type | Passed as      |
/// |----------------|---------------------|-----------------|----------------|
/// | `addr`         | `x: Addr`           | same            | by value       |
/// | `any`          | `x: Val<'_>`        | same            | by value       |
/// | `bool`         | `x: bool`           | same            | by value       |
/// | `count`        | `x: u64`            | same            | by value       |
/// | `double`       | `x: f64`            | same            | by value       |
/// | `int`          | `x: i64`            | same            | by value       |
/// | `interval`     | `x: Duration`       | same            | by value       |
/// | `opaque of T`  | `x: &Opaque<T>`     | `Opaque<T>`     | `&storage`     |
/// | `opaque of T`  | `x: &mut Opaque<T>` | `Opaque<T>`     | `&mut storage` |
/// | `string`       | `x: &Bytes<'_>`     | `Bytes<'_>`     | `&storage`     |
/// | `subnet`       | `x: Subnet`         | same            | by value       |
/// | `time`         | `x: OffsetDateTime` | same            | by value       |
/// | `vector of T`  | `x: &[T]`           | `Vec<T>`        | `&storage`     |
///
/// Reference parameters are extracted into local storage; the wrapper holds
/// them alive for the duration of the call and drops them afterwards (which
/// triggers `Opaque`'s write-back for mutable borrows).
///
/// # Return types
///
/// The return type must implement `IntoBifResult` (e.g. `bool`, `Bytes`,
/// `Vec<f64>`, `Opaque<T>`, or a `#[record]` struct).
///
/// # Example
///
/// ```ignore
/// use zeek_ffi::{Opaque, Val};
///
/// struct BloomFilter;
///
/// // `Val<'_>` maps to a Zeek `any` parameter. The wrapper extracts it
/// // as a zero-copy borrow from the FFI args.
/// #[zeek_macros::bif("DataSketches::bloom_insert")]
/// pub fn insert(filter: &mut Opaque<BloomFilter>, value: Val<'_>) -> bool {
///     filter.insert_val(&value)
/// }
///
/// // Register with: plugin.add_bif_item_function("name", zeek_macros::bif_func!(insert));
/// ```
#[proc_macro_attribute]
pub fn bif(attr: TokenStream, item: TokenStream) -> TokenStream {
    let zeek_name = if attr.is_empty() {
        None
    } else {
        Some(parse_macro_input!(attr as syn::LitStr))
    };
    let func = parse_macro_input!(item as ItemFn);
    match expand_bif(zeek_name.as_ref(), &func) {
        Ok(tokens) => tokens.into(),
        Err(e) => e.into_compile_error().into(),
    }
}

fn extract_params(
    func: &ItemFn,
    ffi: &proc_macro2::TokenStream,
    macros: &proc_macro2::TokenStream,
) -> syn::Result<(Vec<proc_macro2::TokenStream>, Vec<proc_macro2::TokenStream>)> {
    let mut extractions = Vec::new();
    let mut call_args = Vec::new();

    for (i, arg) in func.sig.inputs.iter().enumerate() {
        let FnArg::Typed(pat_ty) = arg else {
            return Err(syn::Error::new(
                arg.span(),
                "bif functions cannot take `self`",
            ));
        };

        if !matches!(pat_ty.pat.as_ref(), Pat::Ident(_)) {
            return Err(syn::Error::new(
                pat_ty.pat.span(),
                "bif parameters must be simple identifiers",
            ));
        }

        let storage_var = format_ident!("__arg_{i}");
        let ty = &*pat_ty.ty;

        match classify_param(ty) {
            ParamKind::Ref(inner) => {
                extractions.push(quote_spanned! { ty.span() =>
                    let #storage_var =
                        <#inner as #macros::FromBifArg>::from_bif_arg(
                            args.at(#i).val()?
                        )?;
                });
                call_args.push(quote!(&#storage_var));
            }
            ParamKind::RefMut(inner) => {
                let clone_assert = extract_opaque_inner(inner).map(|opaque_ty| {
                    quote_spanned! { ty.span() =>
                        const _: fn() = || {
                            fn assert_clone<T: ::core::clone::Clone>() {}
                            assert_clone::<#opaque_ty>();
                        };
                    }
                });
                extractions.push(quote_spanned! { ty.span() =>
                    #clone_assert
                    let mut #storage_var =
                        <#inner as #macros::FromBifArg>::from_bif_arg(
                            args.at(#i).val()?
                        )?;
                });
                call_args.push(quote!(&mut #storage_var));
            }
            ParamKind::RefSlice(elem) => {
                let is_val = matches!(elem, Type::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == "Val"));
                let vec_elem = if is_val {
                    quote!(#ffi::Val<'static>)
                } else {
                    quote!(#elem)
                };
                extractions.push(quote_spanned! { ty.span() =>
                    let #storage_var =
                        <Vec<#vec_elem> as #macros::FromBifArg>::from_bif_arg(
                            args.at(#i).val()?
                        )?;
                });
                call_args.push(quote!(&#storage_var));
            }
            ParamKind::RefStr => {
                return Err(syn::Error::new(
                    ty.span(),
                    "`&str` is not supported; Zeek strings are byte buffers and UTF-8 conversion can fail at runtime. Use `&Bytes<'_>` instead",
                ));
            }
            ParamKind::Value => {
                if let Type::Path(p) = ty
                    && let Some(ident) = p.path.get_ident()
                {
                    let name = ident.to_string();
                    if matches!(
                        name.as_str(),
                        "u8" | "u16" | "u32" | "i8" | "i16" | "i32" | "f32"
                    ) {
                        return Err(syn::Error::new(
                            ty.span(),
                            format!(
                                "`{name}` narrows the Zeek value and may silently fail; use the full-width type instead"
                            ),
                        ));
                    }
                }
                extractions.push(quote_spanned! { ty.span() =>
                    let #storage_var =
                        <#ty as #macros::FromBifArg>::from_bif_arg(
                            args.at(#i).val()?
                        )?;
                });
                call_args.push(quote!(#storage_var));
            }
        }
    }

    Ok((extractions, call_args))
}

fn expand_bif(
    zeek_name: Option<&syn::LitStr>,
    func: &ItemFn,
) -> syn::Result<proc_macro2::TokenStream> {
    let ffi = ffi_path();
    let macros = macros_path();

    let fn_name = &func.sig.ident;
    let mod_name = format_ident!("{fn_name}");
    let vis = &func.vis;

    let (extractions, call_args) = extract_params(func, &ffi, &macros)?;

    let ret_ty = match &func.sig.output {
        ReturnType::Default => {
            return Err(syn::Error::new(
                func.sig.span(),
                "bif functions must have a return type",
            ));
        }
        ReturnType::Type(_, ty) => ty,
    };

    let display_name = zeek_name.map_or_else(|| fn_name.to_string(), syn::LitStr::value);

    let meta_const = zeek_name.map(|name| {
        quote! {
            pub const __BIF_META: #macros::BifMeta = #macros::BifMeta {
                zeek_name: #name,
            };

        }
    });

    let wrapper = quote! {
        #[doc(hidden)]
        #[allow(non_snake_case)]
        #vis mod #mod_name {
            use super::*;

            #meta_const

            pub fn __bif_wrapper(
                _frame: ::std::pin::Pin<&mut #ffi::zeek::detail::Frame>,
                args: &#ffi::zeek::Args,
            ) -> #ffi::cxx::UniquePtr<#ffi::zeek::ValPtr> {
                (|| -> ::core::option::Option<#ffi::cxx::UniquePtr<#ffi::zeek::ValPtr>> {
                    #(#extractions)*
                    <#ret_ty as #macros::IntoBifResult>::into_bif_result(
                        super::#fn_name(#(#call_args),*)
                    )
                })().unwrap_or_else(|| {
                    ::std::eprintln!("internal error: bif {} failed to produce a result", #display_name);
                    #ffi::cxx::UniquePtr::null()
                })
            }
        }
    };

    Ok(quote! {
        #func
        #wrapper
    })
}

enum ParamKind<'a> {
    Ref(&'a Type),
    RefMut(&'a Type),
    /// `&[T]` -- extracted as `Vec<T>`, passed as `&vec`.
    RefSlice(&'a Type),
    /// `&str` -- rejected; UTF-8 conversion from Zeek bytes can fail at runtime.
    RefStr,
    Value,
}

fn classify_param(ty: &Type) -> ParamKind<'_> {
    if let Type::Reference(r) = ty {
        if r.mutability.is_some() {
            return ParamKind::RefMut(&r.elem);
        }
        if let Type::Slice(s) = &*r.elem {
            return ParamKind::RefSlice(&s.elem);
        }
        if matches!(&*r.elem, Type::Path(p) if p.path.is_ident("str")) {
            return ParamKind::RefStr;
        }
        ParamKind::Ref(&r.elem)
    } else {
        ParamKind::Value
    }
}

fn extract_opaque_inner(ty: &Type) -> Option<&Type> {
    if let Type::Path(p) = ty
        && let Some(seg) = p.path.segments.last()
        && seg.ident == "Opaque"
        && let syn::PathArguments::AngleBracketed(args) = &seg.arguments
        && let Some(syn::GenericArgument::Type(inner)) = args.args.first()
    {
        return Some(inner);
    }
    None
}

/// Generates an `IntoBifResult` impl for a struct so it can be returned as a
/// Zeek record from a BIF.
///
/// The attribute accepts the fully qualified Zeek type name.
///
/// # Example
///
/// ```ignore
/// #[zeek_macros::record("DataSketches::DensitySketchCreateResult")]
/// #[derive(Default)]
/// struct DensitySketchCreateResult {
///     value: Option<Opaque<Sketch>>,
///     error: Option<String>,
/// }
/// ```
#[proc_macro_attribute]
pub fn record(attr: TokenStream, item: TokenStream) -> TokenStream {
    let zeek_name = parse_macro_input!(attr as syn::LitStr);
    let strukt = parse_macro_input!(item as ItemStruct);
    match expand_record(&zeek_name, &strukt) {
        Ok(tokens) => tokens.into(),
        Err(e) => e.into_compile_error().into(),
    }
}

/// Generates a Zeek enum type declaration from a Rust enum.
///
/// The attribute accepts the fully-qualified Zeek type name. Variants must be
/// unit variants (no fields). The macro emits `FromBifArg` and `IntoBifResult`
/// impls that convert between the Rust enum and a Zeek `count` using variant
/// index.
///
/// # Example
///
/// ```ignore
/// #[zeek_macros::r#enum("DataSketches::NumStdDev")]
/// enum NumStdDev { One, Two, Three }
/// ```
#[proc_macro_attribute]
pub fn enum_(attr: TokenStream, item: TokenStream) -> TokenStream {
    let zeek_name = parse_macro_input!(attr as syn::LitStr);
    let en = parse_macro_input!(item as syn::ItemEnum);
    match expand_enum(&zeek_name, &en) {
        Ok(tokens) => tokens.into(),
        Err(e) => e.into_compile_error().into(),
    }
}

fn expand_enum(
    zeek_name: &syn::LitStr,
    en: &syn::ItemEnum,
) -> syn::Result<proc_macro2::TokenStream> {
    let ffi = ffi_path();
    let macros = macros_path();

    let enum_name = &en.ident;
    let zeek_name_str = zeek_name.value();

    for v in &en.variants {
        if !matches!(v.fields, syn::Fields::Unit) {
            return Err(syn::Error::new(
                v.ident.span(),
                "enum variants must be unit variants (no fields)",
            ));
        }
    }

    let variants: Vec<_> = en.variants.iter().map(|v| &v.ident).collect();
    let indices: Vec<_> = (0u64..variants.len() as u64).collect();

    Ok(quote! {
        #en

        impl #macros::FromBifArg<'_> for #enum_name {
            fn from_bif_arg(v: &#ffi::zeek::Val) -> ::core::option::Option<Self> {
                let val = #ffi::Val::try_from(v).ok()?;
                let #ffi::Val::Enum(_, n) = val else {
                    return ::core::option::Option::None;
                };
                match n {
                    #(#indices => ::core::option::Option::Some(#enum_name::#variants),)*
                    _ => ::core::option::Option::None,
                }
            }
        }

        #[doc(hidden)]
        impl #enum_name {
            pub const __ENUM_META: #macros::EnumMeta = #macros::EnumMeta {
                zeek_name: #zeek_name_str,
            };
        }
    })
}

enum FieldKind<'a> {
    Opaque(&'a Type),
    String,
    Scalar(&'a Type),
    Vec(&'a Type),
    Val,
}

fn classify_field(ty: &Type) -> Option<FieldKind<'_>> {
    let Type::Path(p) = ty else { return None };
    let seg = p.path.segments.last()?;
    let name = seg.ident.to_string();
    match name.as_str() {
        "Opaque" => Some(FieldKind::Opaque(ty)),
        "Val" => Some(FieldKind::Val),
        "String" => Some(FieldKind::String),
        "bool" | "u8" | "u16" | "u32" | "u64" | "i8" | "i16" | "i32" | "i64" | "f64" => {
            Some(FieldKind::Scalar(ty))
        }
        "Vec" => {
            let PathArguments::AngleBracketed(args) = &seg.arguments else {
                return None;
            };
            let GenericArgument::Type(elem) = args.args.first()? else {
                return None;
            };
            Some(FieldKind::Vec(elem))
        }
        _ => None,
    }
}

fn unwrap_option(ty: &Type) -> Option<&Type> {
    let Type::Path(p) = ty else { return None };
    let seg = p.path.segments.last()?;
    if seg.ident != "Option" {
        return None;
    }
    let PathArguments::AngleBracketed(args) = &seg.arguments else {
        return None;
    };
    let GenericArgument::Type(inner) = args.args.first()? else {
        return None;
    };
    Some(inner)
}

fn push_field_tokens(
    field_expr: &proc_macro2::TokenStream,
    ty: &Type,
) -> syn::Result<proc_macro2::TokenStream> {
    if let Some(inner) = unwrap_option(ty) {
        let some_push = push_field_tokens(&quote!(__val), inner)?;
        return Ok(quote! {
            match #field_expr {
                Some(__val) => { #some_push }
                None => __builder.pin_mut().push_null(),
            }
        });
    }

    let Some(kind) = classify_field(ty) else {
        return Err(syn::Error::new(ty.span(), "unsupported record field type"));
    };

    Ok(match kind {
        FieldKind::Opaque(opaque_ty) => quote! {
            __builder.pin_mut().push_opaque(
                <#opaque_ty>::name(),
                #field_expr.id(),
            );
        },
        FieldKind::String => quote! {
            __builder.pin_mut().push_string(#field_expr.as_bytes());
        },
        FieldKind::Scalar(scalar_ty) => {
            let method = match scalar_ty.span().source_text().as_deref().unwrap_or("") {
                "bool" => quote!(push_bool),
                "f64" => quote!(push_double),
                "i8" | "i16" | "i32" | "i64" => quote!(push_int),
                _ => quote!(push_count),
            };
            quote! {
                __builder.pin_mut().#method(#field_expr.into());
            }
        }
        FieldKind::Vec(elem_ty) => {
            let elem_push = push_field_tokens(&quote!(__elem), elem_ty)?;
            quote! {
                __builder.pin_mut().begin_vector();
                for __elem in #field_expr {
                    #elem_push
                }
                __builder.pin_mut().end_vector();
            }
        }
        FieldKind::Val => quote! {
            #field_expr.build(__builder.pin_mut())
                .expect("Val field build");
        },
    })
}

fn val_field_tokens(
    field_expr: &proc_macro2::TokenStream,
    ty: &Type,
    ffi: &proc_macro2::TokenStream,
) -> Option<proc_macro2::TokenStream> {
    if let Some(inner) = unwrap_option(ty) {
        let some_conv = val_field_tokens(&quote!(__val), inner, ffi)?;
        return Some(quote! {
            match #field_expr {
                ::core::option::Option::Some(__val) => { #some_conv }
                ::core::option::Option::None => #ffi::Val::None,
            }
        });
    }

    let kind = classify_field(ty)?;
    Some(match kind {
        FieldKind::Opaque(_) => return None,
        FieldKind::String => quote! {
            #ffi::Val::String(::std::borrow::Cow::Owned(#field_expr.into_bytes()))
        },
        FieldKind::Scalar(_) => quote! {
            #ffi::Val::from(#field_expr)
        },
        FieldKind::Vec(elem_ty) => {
            let elem_conv = val_field_tokens(&quote!(__elem), elem_ty, ffi)?;
            quote! {
                #ffi::Val::Vec(
                    #field_expr.into_iter().map(|__elem| #elem_conv).collect()
                )
            }
        }
        FieldKind::Val => quote! { #field_expr },
    })
}

fn expand_record(
    zeek_name: &syn::LitStr,
    strukt: &ItemStruct,
) -> syn::Result<proc_macro2::TokenStream> {
    let ffi = ffi_path();
    let macros = macros_path();

    let struct_name = &strukt.ident;

    let syn::Fields::Named(fields) = &strukt.fields else {
        return Err(syn::Error::new(
            strukt.span(),
            "record structs must have named fields",
        ));
    };

    let field_names: Vec<_> = fields
        .named
        .iter()
        .map(|f| f.ident.as_ref().expect("named field"))
        .collect();

    let field_name_strs: Vec<_> = field_names.iter().map(ToString::to_string).collect();

    let mut field_pushes = Vec::new();
    for (i, f) in fields.named.iter().enumerate() {
        let name = &field_names[i];
        let push = push_field_tokens(&quote!(self.#name), &f.ty)?;
        if i > 0 {
            field_pushes.push(quote! {
                __builder.pin_mut().next_field();
            });
        }
        field_pushes.push(push);
    }

    let zeek_name_str = zeek_name.value();

    let val_conversions: Option<Vec<_>> = fields
        .named
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let name = &field_names[i];
            let name_str = &field_name_strs[i];
            let conv = val_field_tokens(&quote!(__self.#name), &f.ty, &ffi)?;
            Some(quote! {
                (::std::borrow::Cow::Borrowed(#name_str), #conv)
            })
        })
        .collect();

    let from_val_impl = val_conversions.map(|convs| {
        quote! {
            impl ::core::convert::From<#struct_name> for #ffi::Val<'static> {
                fn from(__self: #struct_name) -> Self {
                    #ffi::Val::Record(
                        #ffi::types::TypeId::new(#zeek_name_str),
                        ::std::vec![#(#convs),*],
                    )
                }
            }
        }
    });

    Ok(quote! {
        #strukt

        #from_val_impl

        impl #macros::IntoBifResult for #struct_name {
            fn into_bif_result(self) -> ::core::option::Option<
                #ffi::cxx::UniquePtr<#ffi::zeek::ValPtr>
            > {
                let __type = #ffi::zeek::id::find_type(#zeek_name_str);
                let mut __builder = #ffi::support::ValBuilder::make(__type);
                let __names: &[&str] = &[#(#field_name_strs),*];
                __builder.pin_mut().begin_record(#zeek_name_str, __names);
                #(#field_pushes)*
                __builder.pin_mut().end_record();
                ::core::option::Option::Some(__builder.pin_mut().finish())
            }
        }

        impl #ffi::ZeekType for #struct_name {
            fn zeek_type() -> &'static #ffi::zeek::TypePtr {
                ::std::thread_local! {
                    static CACHE: ::std::cell::OnceCell<&'static #ffi::zeek::TypePtr> =
                        const { ::std::cell::OnceCell::new() };
                }
                CACHE.with(|c| *c.get_or_init(|| #ffi::zeek::id::find_type(#zeek_name_str)))
            }
        }

        #[doc(hidden)]
        impl #struct_name {
            pub const __RECORD_META: #macros::RecordMeta = #macros::RecordMeta {
                zeek_name: #zeek_name_str,
            };
        }
    })
}

/// Declares a Zeek plugin with automatic bif registration.
///
/// Accepts an optional list of bif function paths and optional
/// `name`/`description` overrides (which default to `CARGO_PKG_NAME`
/// and `CARGO_PKG_DESCRIPTION`).
///
/// ```ignore
/// zeek_macros::plugin!(
///     name = "my-plugin",
///     description = "A custom plugin",
///     bloom::create,
///     bloom::insert,
///     hll::create,
/// );
/// ```
#[proc_macro]
pub fn plugin(input: TokenStream) -> TokenStream {
    let args = parse_macro_input!(input as plugin_macro::PluginArgs);
    plugin_macro::expand(args).into()
}

#[cfg(test)]
mod test {
    #[test]
    fn trybuild() {
        let t = trybuild::TestCases::new();

        t.compile_fail(format!("{}/tests/ui/fail-*.rs", env!("CARGO_MANIFEST_DIR")));
    }
}
