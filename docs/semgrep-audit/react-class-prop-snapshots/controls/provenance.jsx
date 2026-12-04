import React, { Component } from 'react';

class FileLocalBase {
  constructor(props) {
    this.props = props;
  }
}

export class FileLocalComponent extends FileLocalBase {
  state = { title: this.props.title };

  render() {
    return <p>{this.state.title}</p>;
  }
}

export function shadowedNamedBase(Component) {
  return class LooksLikeReact extends Component {
    state = { label: this.props.label };

    render() {
      return <p>{this.state.label}</p>;
    }
  }
}

export function shadowedNamespace(React) {
  return class NamespacedLookalike extends React.PureComponent {
    state = { caption: this.props.caption };

    render() {
      return <p>{this.state.caption}</p>;
    }
  }
}

export class UnboundGlobal extends GlobalComponent {
  state = { caption: this.props.caption };

  render() {
    return <p>{this.state.caption}</p>;
  }
}
