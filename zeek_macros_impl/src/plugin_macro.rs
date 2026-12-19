use proc_macro2::TokenStream;
use quote::quote;
use syn::parse::{Parse, ParseStream};
use syn::{Expr, Ident, Path, Token};

pub(crate) struct PluginArgs {
    name: Option<Expr>,
    description: Option<Expr>,
    bifs: Vec<Path>,
}

impl Parse for PluginArgs {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let mut name = None;
        let mut description = None;
        let mut bifs = Vec::new();

        while !input.is_empty() {
            if input.peek(Ident) && input.peek2(Token![=]) {
                let key: Ident = input.parse()?;
                let _: Token![=] = input.parse()?;
                let value: Expr = input.parse()?;
                match key.to_string().as_str() {
                    "name" => name = Some(value),
                    "description" => description = Some(value),
                    _ => return Err(syn::Error::new(key.span(), "unknown key")),
                }
            } else {
                bifs.push(input.parse::<Path>()?);
            }

            if !input.is_empty() {
                let _: Token![,] = input.parse()?;
            }
        }

        Ok(Self {
            name,
            description,
            bifs,
        })
    }
}

pub(crate) fn expand(args: PluginArgs) -> TokenStream {
    let ffi = crate::ffi_path();

    let name_expr = args
        .name
        .unwrap_or_else(|| syn::parse_quote!(env!("CARGO_PKG_NAME")));
    let desc_expr = args
        .description
        .unwrap_or_else(|| syn::parse_quote!(env!("CARGO_PKG_DESCRIPTION")));

    let registrations: Vec<_> = args
        .bifs
        .iter()
        .map(|path| {
            quote! {
                plugin.pin_mut().add_bif_item_function(
                    #path::__BIF_META.zeek_name,
                    #path::__bif_wrapper,
                );
            }
        })
        .collect();

    // Inlined from the `ctor` crate: proc macro attributes cannot be
    // resolved through re-exports, so we emit the linker-section
    // constructor directly to avoid leaking `ctor` as a dependency.
    quote! {
        struct __ZeekPlugin(
            #[allow(unused)]
            #ffi::cxx::UniquePtr<#ffi::support::PluginWrapper>,
        );

        impl __ZeekPlugin {
            fn new() -> Self {
                let mut plugin =
                    #ffi::support::PluginWrapper::new(#name_expr, #desc_expr);
                #(#registrations)*
                Self(plugin)
            }
        }

        #[used]
        #[cfg_attr(
            target_os = "linux",
            unsafe(link_section = ".init_array")
        )]
        #[cfg_attr(
            target_os = "macos",
            unsafe(link_section = "__DATA,__mod_init_func")
        )]
        static __ZEEK_PLUGIN_INIT: unsafe extern "C" fn() = {
            unsafe extern "C" fn init() {
                static PLUGIN: ::std::sync::LazyLock<__ZeekPlugin> =
                    ::std::sync::LazyLock::new(__ZeekPlugin::new);
                let _ = &*PLUGIN;
            }
            init
        };
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use syn::parse_str;

    #[test]
    fn bare_bif_path() {
        let args: PluginArgs = parse_str("my_bif").unwrap();
        assert_eq!(args.bifs.len(), 1);
        assert!(args.bifs[0].get_ident().is_some());
    }

    #[test]
    fn qualified_bif_path() {
        let args: PluginArgs = parse_str("bloom::create").unwrap();
        assert_eq!(args.bifs.len(), 1);
        assert_eq!(args.bifs[0].segments.len(), 2);
    }

    #[test]
    fn mixed_bif_paths() {
        let args: PluginArgs = parse_str("my_bif, bloom::create").unwrap();
        assert_eq!(args.bifs.len(), 2);
        assert!(args.bifs[0].get_ident().is_some());
        assert_eq!(args.bifs[1].segments.len(), 2);
    }
}
